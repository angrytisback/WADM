import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import SitesOverviewWidget from './SitesOverviewWidget';

const mk = (over: Record<string, unknown>) => ({
  id: 'aaaaaaaaaaaa', domain: 'a.example.com', runtime_kind: 'php_nginx', nginx_version: '1.26',
  php_version: '8.3', local_port: 20001, memory_limit_mb: 256, cpus: 0.5, ssl_enabled: false,
  status: 'running', last_error: null, created_at: '', updated_at: '', ...over,
});

function stubSites(body: unknown, ok = true) {
  vi.stubGlobal('fetch', vi.fn(async () => ({ ok, status: ok ? 200 : 500, json: async () => body })));
}

afterEach(() => vi.unstubAllGlobals());

describe('SitesOverviewWidget', () => {
  it('summarizes running and stopped sites and the runtime mix', async () => {
    stubSites([
      mk({}),
      mk({ domain: 'b.example.com', php_version: '8.4' }),
      mk({ domain: 'c.example.com', status: 'stopped' }),
      mk({ domain: 'd.example.com', runtime_kind: 'static', php_version: null }),
      mk({ domain: 'e.example.com', status: 'error' }),
    ]);
    render(<SitesOverviewWidget onNavigate={vi.fn()} refreshMs={60_000} />);
    expect(await screen.findByLabelText('Running sites')).toHaveTextContent('3');
    expect(screen.getByText(/5 total · 1 stopped/)).toBeInTheDocument();
    expect(screen.getByText('1 need attention')).toBeInTheDocument();
    expect(screen.getByText(/PHP 8\.3 ×3 · PHP 8\.4 ×1 · static ×1/)).toBeInTheDocument();
  });

  it('shows an empty state and navigates to the Sites tab', async () => {
    stubSites([]);
    const onNavigate = vi.fn();
    render(<SitesOverviewWidget onNavigate={onNavigate} refreshMs={60_000} />);
    expect(await screen.findByText('No sites yet')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Sites overview' }));
    expect(onNavigate).toHaveBeenCalledWith('sites');
  });

  it('is operable from the keyboard', async () => {
    stubSites([]);
    const onNavigate = vi.fn();
    render(<SitesOverviewWidget onNavigate={onNavigate} refreshMs={60_000} />);
    await screen.findByText('No sites yet');
    screen.getByRole('button', { name: 'Sites overview' }).focus();
    await userEvent.keyboard('{Enter}');
    expect(onNavigate).toHaveBeenCalledWith('sites');
  });

  it('degrades gracefully when the request fails', async () => {
    stubSites({}, false);
    render(<SitesOverviewWidget onNavigate={vi.fn()} refreshMs={60_000} />);
    await waitFor(() => expect(screen.getByText('Sites unavailable')).toBeInTheDocument());
  });
});
