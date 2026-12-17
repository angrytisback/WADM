/* eslint-disable react-refresh/only-export-components */
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { useAuth } from './AuthContext';
import { useToast } from './ToastContext';
import { deleteLayout, fetchLayout, saveLayout } from '../api/uiPreferences';
import {
  emptyLayout,
  isLayoutEmpty,
  moveNavItem as moveNavItemIn,
  moveWidget as moveWidgetIn,
  resolveNavGroups,
  resolveWidgets,
  sanitizeLayout,
  toggleHideNavItem as toggleHideNavItemIn,
  toggleHideWidget as toggleHideWidgetIn,
  togglePinNavItem as togglePinNavItemIn,
  type ResolvedNavGroup,
  type ResolvedWidget,
  type UiLayoutPreferences,
} from '../utils/layout';

const SAVE_DEBOUNCE_MS = 600;
const storageKey = (user: string) => `wadm:ui_layout:${user}`;

interface LayoutContextType {
  editMode: boolean;
  setEditMode: (on: boolean) => void;
  /** Sidebar groups (pinned group first when present), including hidden items. */
  navGroups: ResolvedNavGroup[];
  /** Dashboard widgets in display order, including hidden ones. */
  widgets: ResolvedWidget[];
  moveNavItem: (id: string, toGroupId: string, toIndex: number) => void;
  togglePinNavItem: (id: string) => void;
  toggleHideNavItem: (id: string) => void;
  moveWidget: (id: string, toIndex: number) => void;
  toggleHideWidget: (id: string) => void;
  resetLayout: () => void;
}

const LayoutContext = createContext<LayoutContextType | undefined>(undefined);

export function useLayout() {
  const context = useContext(LayoutContext);
  if (!context) {
    throw new Error('useLayout must be used within a LayoutProvider');
  }
  return context;
}

function readLocal(user: string): UiLayoutPreferences {
  try {
    const raw = window.localStorage.getItem(storageKey(user));
    return raw ? sanitizeLayout(JSON.parse(raw)) : emptyLayout();
  } catch {
    return emptyLayout();
  }
}

function writeLocal(user: string, layout: UiLayoutPreferences | null) {
  try {
    if (layout && !isLayoutEmpty(layout)) {
      window.localStorage.setItem(storageKey(user), JSON.stringify(layout));
    } else {
      window.localStorage.removeItem(storageKey(user));
    }
  } catch {
    // Storage may be unavailable (private mode / quota); the server copy still applies.
  }
}

export function LayoutProvider({ children }: { children: ReactNode }) {
  const { user, isAuthenticated } = useAuth();
  const { addToast } = useToast();
  const username = isAuthenticated && user ? user.username : null;

  const [layout, setLayout] = useState<UiLayoutPreferences>(emptyLayout);
  const [editMode, setEditMode] = useState(false);
  const saveTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  // Layout changes made before the server copy arrives must win over it.
  const dirty = useRef(false);

  const clearTimer = () => {
    if (saveTimer.current) {
      clearTimeout(saveTimer.current);
      saveTimer.current = null;
    }
  };

  // Hydrate from localStorage during render when the identity changes (no flicker, no effect
  // cascade), then reconcile with the server in the effect below.
  const [owner, setOwner] = useState<string | null>(null);
  if (owner !== username) {
    setOwner(username);
    setLayout(username ? readLocal(username) : emptyLayout());
    setEditMode(false);
  }

  useEffect(() => {
    clearTimer();
    dirty.current = false;
    if (!username) return;
    let cancelled = false;
    fetchLayout()
      .then((remote) => {
        if (cancelled || dirty.current || !remote) return;
        setLayout(remote);
        writeLocal(username, remote);
      })
      .catch(() => {
        // Offline or older server: keep the local copy silently.
      });
    return () => {
      cancelled = true;
      clearTimer();
    };
  }, [username]);

  const scheduleSave = useCallback(
    (next: UiLayoutPreferences) => {
      if (!username) return;
      writeLocal(username, next);
      clearTimer();
      saveTimer.current = setTimeout(() => {
        saveTimer.current = null;
        saveLayout(next).catch((e: unknown) => {
          addToast(
            `Could not save your layout to the server (${e instanceof Error ? e.message : 'error'}). It is kept in this browser.`,
            'error',
          );
        });
      }, SAVE_DEBOUNCE_MS);
    },
    [username, addToast],
  );

  const update = useCallback(
    (fn: (prev: UiLayoutPreferences) => UiLayoutPreferences) => {
      setLayout((prev) => {
        const next = fn(prev);
        if (next === prev) return prev;
        dirty.current = true;
        scheduleSave(next);
        return next;
      });
    },
    [scheduleSave],
  );

  const resetLayout = useCallback(() => {
    clearTimer();
    dirty.current = true;
    setLayout(emptyLayout());
    if (!username) return;
    writeLocal(username, null);
    deleteLayout().catch((e: unknown) => {
      addToast(`Could not reset your layout on the server (${e instanceof Error ? e.message : 'error'}).`, 'error');
    });
  }, [username, addToast]);

  const value = useMemo<LayoutContextType>(
    () => ({
      editMode,
      setEditMode,
      navGroups: resolveNavGroups(layout),
      widgets: resolveWidgets(layout),
      moveNavItem: (id, toGroupId, toIndex) => update((p) => moveNavItemIn(p, id, toGroupId, toIndex)),
      togglePinNavItem: (id) => update((p) => togglePinNavItemIn(p, id)),
      toggleHideNavItem: (id) => update((p) => toggleHideNavItemIn(p, id)),
      moveWidget: (id, toIndex) => update((p) => moveWidgetIn(p, id, toIndex)),
      toggleHideWidget: (id) => update((p) => toggleHideWidgetIn(p, id)),
      resetLayout,
    }),
    [editMode, layout, update, resetLayout],
  );

  return <LayoutContext.Provider value={value}>{children}</LayoutContext.Provider>;
}
