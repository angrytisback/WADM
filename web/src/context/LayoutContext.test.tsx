import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { LayoutProvider, useLayout } from './LayoutContext';

vi.mock('./AuthContext', () => ({
  useAuth: () => ({ isAuthenticated: true, user: { username: 'alice', role: 'admin' } }),
}));
const addToast = vi.fn();
vi.mock('./ToastContext', () => ({
  useToast: () => ({ addToast }),
}));

function Probe() {
  const l = useLayout();
  const main = l.navGroups.find((g) => g.id === 'main');
  return (
    <div>
      <div data-testid="edit">{String(l.editMode)}</div>
      <div data-testid="main">{main?.items.map((i) => `${i.id}${i.hidden ? '!' : ''}`).join(',')}</div>
      <div data-testid="first-group">{l.navGroups[0]?.id}</div>
      <div data-testid="widgets">{l.widgets.map((w) => `${w.id}${w.hidden ? '!' : ''}`).join(',')}</div>
      <button onClick={() => l.setEditMode(true)}>edit</button>
      <button onClick={() => l.moveNavItem('info', 'main', 0)}>move-info</button>
      <button onClick={() => l.toggleHideNavItem('dashboard')}>hide-dashboard</button>
      <button onClick={() => l.toggleHideNavItem('usage')}>hide-usage</button>
      <button onClick={() => l.togglePinNavItem('docker')}>pin-docker</button>
      <button onClick={() => l.moveWidget('sites-overview', 0)}>move-widget</button>
      <button onClick={() => l.resetLayout()}>reset</button>
    </div>
  );
}

function mockFetch(remote: unknown = null) {
  const calls: { url: string; method: string }[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, method: init?.method ?? 'GET' });
      return new Response(JSON.stringify({ layout: remote }), { status: 200 });
    }),
  );
  return calls;
}

beforeEach(() => {
  window.localStorage.clear();
  addToast.mockClear();
  vi.unstubAllGlobals();
});

describe('LayoutProvider', () => {
  it('hydrates instantly from localStorage', () => {
    mockFetch();
    window.localStorage.setItem(
      'wadm:ui_layout:alice',
      JSON.stringify({ pinned_ids: ['docker'], hidden_nav_ids: ['usage'] }),
    );
    render(<LayoutProvider><Probe /></LayoutProvider>);
    expect(screen.getByTestId('first-group')).toHaveTextContent('pinned');
    expect(screen.getByTestId('main')).toHaveTextContent('usage!');
  });

  it('reconciles with the server copy', async () => {
    mockFetch({ dashboard_widgets: ['sites-overview'] });
    render(<LayoutProvider><Probe /></LayoutProvider>);
    await waitFor(() => expect(screen.getByTestId('widgets').textContent?.startsWith('sites-overview')).toBe(true));
  });

  it('reorders, persists locally and debounces a PUT', async () => {
    const calls = mockFetch();
    render(<LayoutProvider><Probe /></LayoutProvider>);
    await waitFor(() => expect(calls.some((c) => c.method === 'GET')).toBe(true));
    await userEvent.click(screen.getByText('move-info'));
    expect(screen.getByTestId('main').textContent?.startsWith('info,')).toBe(true);
    expect(JSON.parse(window.localStorage.getItem('wadm:ui_layout:alice') ?? '{}').sidebar_groups[0].items[0]).toBe('info');
    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true), { timeout: 3000 });
  });

  it('refuses to hide protected entries but hides others', async () => {
    mockFetch();
    render(<LayoutProvider><Probe /></LayoutProvider>);
    await userEvent.click(screen.getByText('hide-dashboard'));
    expect(screen.getByTestId('main').textContent).not.toContain('dashboard!');
    await userEvent.click(screen.getByText('hide-usage'));
    expect(screen.getByTestId('main').textContent).toContain('usage!');
  });

  it('toggles edit mode', async () => {
    mockFetch();
    render(<LayoutProvider><Probe /></LayoutProvider>);
    expect(screen.getByTestId('edit')).toHaveTextContent('false');
    await userEvent.click(screen.getByText('edit'));
    expect(screen.getByTestId('edit')).toHaveTextContent('true');
  });

  it('reset restores defaults, clears storage and calls DELETE', async () => {
    const calls = mockFetch();
    render(<LayoutProvider><Probe /></LayoutProvider>);
    await userEvent.click(screen.getByText('pin-docker'));
    await userEvent.click(screen.getByText('move-widget'));
    expect(screen.getByTestId('first-group')).toHaveTextContent('pinned');
    await act(async () => {
      await userEvent.click(screen.getByText('reset'));
    });
    expect(screen.getByTestId('first-group')).toHaveTextContent('main');
    expect(screen.getByTestId('widgets').textContent?.startsWith('system-load')).toBe(true);
    expect(window.localStorage.getItem('wadm:ui_layout:alice')).toBeNull();
    expect(calls.some((c) => c.method === 'DELETE')).toBe(true);
  });

  it('toasts when the server save fails but keeps the local layout', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_u: string, init?: RequestInit) =>
        init?.method === 'PUT'
          ? new Response(JSON.stringify({ error: 'boom' }), { status: 500 })
          : new Response(JSON.stringify({ layout: null }), { status: 200 }),
      ),
    );
    render(<LayoutProvider><Probe /></LayoutProvider>);
    await userEvent.click(screen.getByText('pin-docker'));
    await waitFor(() => expect(addToast).toHaveBeenCalled(), { timeout: 3000 });
    expect(screen.getByTestId('first-group')).toHaveTextContent('pinned');
  });
});
