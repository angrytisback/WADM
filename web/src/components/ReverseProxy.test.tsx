import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ReverseProxy, { type ProxyRoute } from './ReverseProxy';

const addToast = vi.fn();
const confirm = vi.fn();
let admin = true;
let operator = true;

vi.mock('../context/ToastContext', () => ({ useToast: () => ({ addToast }) }));
vi.mock('../context/ModalContext', () => ({ useModal: () => ({ confirm }) }));
vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({
    isAdmin: () => admin,
    canOperate: () => operator,
  }),
}));

const initialRoutes: ProxyRoute[] = [
  {
    id: 'route-uuid-1',
    app_id: 'nextcloud',
    domain: 'cloud.example.com',
    path_prefix: '/apps/nextcloud',
    target_url: 'http://127.0.0.1:18080',
    websocket_support: true,
    created_at: '2026-10-10T20:00:00Z',
  },
  {
    id: 'route-uuid-2',
    app_id: 'grafana',
    domain: null,
    path_prefix: '/apps/grafana',
    target_url: 'https://127.0.0.1:3000',
    websocket_support: false,
    created_at: '2026-10-11T12:30:00Z',
  },
];

let routes: ProxyRoute[];
let calls: Array<{ url: string; method: string; body: unknown }>;

beforeEach(() => {
  admin = true;
  operator = true;
  routes = [...initialRoutes];
  calls = [];
  addToast.mockReset();
  confirm.mockReset();

  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ url, method, body });

      const json = (data: unknown, status = 200) => ({
        ok: status >= 200 && status < 300,
        status,
        json: async () => data,
      });

      if (url === '/api/proxy/routes' && method === 'GET') {
        return json(routes);
      }
      if (url === '/api/proxy/routes' && method === 'POST') {
        const created = body as ProxyRoute;
        routes = [created, ...routes.filter((r) => r.app_id !== created.app_id)];
        return json(created, 201);
      }
      if (url.startsWith('/api/proxy/routes/') && method === 'DELETE') {
        const appId = decodeURIComponent(url.slice('/api/proxy/routes/'.length));
        routes = routes.filter((r) => r.app_id !== appId);
        return json(`Proxy route for '${appId}' deleted`, 200);
      }
      return json({ error: 'Not found' }, 404);
    }),
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('ReverseProxy', () => {
  it('renders the route list with details and websocket badges', async () => {
    render(<ReverseProxy />);

    const ncRow = await screen.findByTestId('proxy-row-nextcloud');
    expect(within(ncRow).getByText('nextcloud')).toBeInTheDocument();
    expect(within(ncRow).getByText('route-uuid-1')).toBeInTheDocument();
    expect(within(ncRow).getByText('cloud.example.com')).toBeInTheDocument();
    expect(within(ncRow).getByText('/apps/nextcloud')).toBeInTheDocument();
    expect(within(ncRow).getByText('http://127.0.0.1:18080')).toBeInTheDocument();
    expect(within(ncRow).getByText('Enabled')).toBeInTheDocument();

    const gfRow = screen.getByTestId('proxy-row-grafana');
    expect(within(gfRow).getByText('grafana')).toBeInTheDocument();
    expect(within(gfRow).getByText('https://127.0.0.1:3000')).toBeInTheDocument();
    expect(within(gfRow).getByText('Disabled')).toBeInTheDocument();
  });

  it('shows read-only notice and hides mutating controls for operators', async () => {
    admin = false;
    operator = true;
    render(<ReverseProxy />);

    await screen.findByTestId('proxy-row-nextcloud');
    expect(screen.getByRole('status')).toHaveTextContent(/read-only/i);
    expect(screen.queryByRole('button', { name: /new route/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /delete nextcloud/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: /actions/i })).not.toBeInTheDocument();
  });

  it('validates fields before creating a route', async () => {
    render(<ReverseProxy />);
    await screen.findByTestId('proxy-row-nextcloud');

    await userEvent.click(screen.getByRole('button', { name: /new route/i }));

    // Missing app_id
    await userEvent.click(screen.getByRole('button', { name: /create route/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/app id is required/i);
    expect(calls.some((c) => c.method === 'POST')).toBe(false);

    // Invalid target_url scheme
    await userEvent.type(screen.getByLabelText('App ID'), 'portainer');
    await userEvent.type(screen.getByLabelText('Target URL'), 'ftp://127.0.0.1:9000');
    await userEvent.click(screen.getByRole('button', { name: /create route/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/http:\/\/ or https:\/\//i);
    expect(calls.some((c) => c.method === 'POST')).toBe(false);

    // Missing both domain and path_prefix
    await userEvent.clear(screen.getByLabelText('Target URL'));
    await userEvent.type(screen.getByLabelText('Target URL'), 'http://127.0.0.1:9000');
    await userEvent.click(screen.getByRole('button', { name: /create route/i }));
    expect(screen.getByRole('alert')).toHaveTextContent(/domain or path prefix/i);
    expect(calls.some((c) => c.method === 'POST')).toBe(false);
  });

  it('allows admins to create a route and refreshes the list', async () => {
    render(<ReverseProxy />);
    await screen.findByTestId('proxy-row-nextcloud');

    await userEvent.click(screen.getByRole('button', { name: /new route/i }));
    await userEvent.type(screen.getByLabelText('App ID'), 'portainer');
    await userEvent.type(screen.getByLabelText('Domain'), 'portainer.example.com');
    await userEvent.type(screen.getByLabelText('Target URL'), 'http://127.0.0.1:9000');
    await userEvent.click(screen.getByRole('button', { name: /create route/i }));

    await waitFor(() => expect(calls.some((c) => c.method === 'POST')).toBe(true));
    const post = calls.find((c) => c.method === 'POST')!;
    expect(post.url).toBe('/api/proxy/routes');
    expect(post.body).toMatchObject({
      app_id: 'portainer',
      domain: 'portainer.example.com',
      path_prefix: null,
      target_url: 'http://127.0.0.1:9000',
      websocket_support: true,
    });
    expect(typeof (post.body as ProxyRoute).id).toBe('string');
    expect((post.body as ProxyRoute).id.length).toBeGreaterThan(0);
    expect(typeof (post.body as ProxyRoute).created_at).toBe('string');

    await screen.findByTestId('proxy-row-portainer');
    expect(addToast).toHaveBeenCalledWith('Proxy route for portainer created', 'success');
  });

  it('deletes a route only after modal confirmation', async () => {
    confirm.mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    render(<ReverseProxy />);
    await screen.findByTestId('proxy-row-nextcloud');

    // Declined
    await userEvent.click(screen.getByRole('button', { name: /delete nextcloud/i }));
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(1));
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
    expect(screen.getByTestId('proxy-row-nextcloud')).toBeInTheDocument();

    // Confirmed
    await userEvent.click(screen.getByRole('button', { name: /delete nextcloud/i }));
    await waitFor(() => expect(calls.some((c) => c.method === 'DELETE')).toBe(true));
    const del = calls.find((c) => c.method === 'DELETE')!;
    expect(del.url).toBe('/api/proxy/routes/nextcloud');
    await waitFor(() => expect(screen.queryByTestId('proxy-row-nextcloud')).not.toBeInTheDocument());
    expect(addToast).toHaveBeenCalledWith('Proxy route for nextcloud deleted', 'success');
  });
});
