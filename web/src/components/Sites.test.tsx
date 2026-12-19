import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Sites } from './Sites';

const trackJob = vi.fn();
const confirm = vi.fn();
let operator = true;
let admin = false;

vi.mock('../context/ToastContext', () => ({ useToast: () => ({ addToast: vi.fn() }) }));
vi.mock('../context/JobContext', () => ({ useJobs: () => ({ trackJob }) }));
vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({ canOperate: () => operator, isAdmin: () => admin }),
}));
vi.mock('./DnsSetupOffer', () => ({
  default: ({ domain, kind, onClose }: { domain: string; kind?: string; onClose: () => void }) => (
    <div role="dialog" aria-label="dns offer">
      dns {kind} {domain}
      <button onClick={onClose}>close offer</button>
    </div>
  ),
}));
vi.mock('../context/ModalContext', () => ({ useModal: () => ({ confirm }) }));

const catalog = {
  nginx: ['1.24', '1.26', '1.27'],
  php: ['8.1', '8.2', '8.3', '8.4'],
  default_nginx: '1.26',
  default_php: '8.3',
  docker_available: true,
};

const site = {
  id: 'aaaaaaaaaaaa',
  domain: 'blog.example.com',
  runtime_kind: 'php_nginx',
  nginx_version: '1.26',
  php_version: '8.3',
  local_port: 20001,
  memory_limit_mb: 256,
  cpus: 0.5,
  ssl_enabled: false,
  status: 'running',
  last_error: null,
  created_at: '',
  updated_at: '',
};

let calls: Array<{ url: string; method: string; body: unknown }>;
let sitesList: unknown[];
let savedConfig: unknown;
let configError: unknown;

beforeEach(() => {
  operator = true;
  admin = false;
  sitesList = [site];
  configError = null;
  savedConfig = {
    php: {
      memory_limit: '256M',
      upload_max_filesize: '64M',
      post_max_size: '64M',
      max_execution_time: 60,
      display_errors: false,
    },
    custom_nginx: '',
  };
  calls = [];
  trackJob.mockReset();
  confirm.mockReset();
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ url, method, body });
      const json = (b: unknown, ok = true) => ({ ok, status: ok ? 200 : 400, json: async () => b });
      if (url === '/api/sites/runtimes') return json(catalog);
      if (url.endsWith('/config') && method === 'GET') return json(savedConfig);
      if (url.endsWith('/config') && method === 'PUT') {
        if (configError) return json(configError, false);
        savedConfig = body;
        return json(body);
      }
      if (url.includes('/logs?')) return json({ kind: 'error', content: 'boom line 1\nboom line 2' });
      if (url === '/api/sites' && method === 'GET') return json(sitesList);
      if (url === '/api/sites' && method === 'POST') return json({ job_id: 'job-1', site }, true);
      if (method === 'PATCH' || method === 'POST' || method === 'DELETE') return json({ job_id: 'job-2', site });
      return json({}, false);
    }),
  );
});
afterEach(() => vi.unstubAllGlobals());

describe('Sites', () => {
  it('renders sites with status and runtime badges', async () => {
    render(<Sites pollMs={10_000} />);
    const row = await screen.findByTestId('site-row-blog.example.com');
    expect(within(row).getByText('running')).toBeInTheDocument();
    expect(within(row).getByText('nginx 1.26')).toBeInTheDocument();
    expect(within(row).getByText('php 8.3')).toBeInTheDocument();
    expect(within(row).getByText('127.0.0.1:20001')).toBeInTheDocument();
  });

  it('hides mutating controls from viewers', async () => {
    operator = false;
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    expect(screen.queryByRole('button', { name: /new site/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /restart/i })).not.toBeInTheDocument();
  });

  it('creates a site and tracks the job', async () => {
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    const open = screen.getByRole('button', { name: /new site/i });
    await waitFor(() => expect(open).toBeEnabled());
    await userEvent.click(open);

    const submit = screen.getByRole('button', { name: /create site/i });
    expect(submit).toBeDisabled();
    await userEvent.type(screen.getByLabelText('Domain'), 'shop.example.org');
    await userEvent.selectOptions(screen.getByLabelText('PHP version'), '8.4');
    expect(submit).toBeEnabled();
    await userEvent.click(submit);

    await waitFor(() => expect(trackJob).toHaveBeenCalledWith('job-1', 'Creating shop.example.org'));
    const post = calls.find((c) => c.url === '/api/sites' && c.method === 'POST');
    expect(post?.body).toMatchObject({
      domain: 'shop.example.org',
      runtime_kind: 'php_nginx',
      nginx_version: '1.26',
      php_version: '8.4',
      memory_limit_mb: 256,
      cpus: 0.5,
    });
  });

  it('rejects an invalid domain', async () => {
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    const open = screen.getByRole('button', { name: /new site/i });
    await waitFor(() => expect(open).toBeEnabled());
    await userEvent.click(open);
    await userEvent.type(screen.getByLabelText('Domain'), 'not a domain');
    expect(screen.getByRole('button', { name: /create site/i })).toBeDisabled();
  });

  it('switches PHP and Nginx versions independently and sends only the changes', async () => {
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /switch runtime of blog/i }));

    const apply = screen.getByRole('button', { name: /apply runtime/i });
    expect(apply).toBeDisabled();
    await userEvent.selectOptions(screen.getByLabelText('PHP version'), '8.2');
    await userEvent.click(apply);

    await waitFor(() => expect(trackJob).toHaveBeenCalledWith('job-2', 'Switching runtime of blog.example.com'));
    const patch = calls.find((c) => c.method === 'PATCH');
    expect(patch?.url).toBe('/api/sites/aaaaaaaaaaaa/runtime');
    expect(patch?.body).toEqual({ php_version: '8.2' });

    // Nginx alone
    await userEvent.click(screen.getByRole('button', { name: /switch runtime of blog/i }));
    await userEvent.selectOptions(screen.getByLabelText('Nginx version'), '1.27');
    await userEvent.click(screen.getByRole('button', { name: /apply runtime/i }));
    await waitFor(() => expect(calls.filter((c) => c.method === 'PATCH')).toHaveLength(2));
    expect(calls.filter((c) => c.method === 'PATCH')[1].body).toEqual({ nginx_version: '1.27' });
  });

  it('asks for confirmation before deleting and purges files only when approved', async () => {
    confirm.mockResolvedValueOnce(true).mockResolvedValueOnce(true);
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /delete blog/i }));
    await waitFor(() => expect(trackJob).toHaveBeenCalled());
    expect(calls.find((c) => c.method === 'DELETE')?.url).toBe('/api/sites/aaaaaaaaaaaa?purge=true');
  });

  it('does nothing when deletion is declined', async () => {
    confirm.mockResolvedValueOnce(false);
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /delete blog/i }));
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(1));
    expect(calls.some((c) => c.method === 'DELETE')).toBe(false);
  });

  it('edits PHP settings and saves them', async () => {
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /configure blog/i }));
    const mem = await screen.findByLabelText('memory_limit');
    await userEvent.clear(mem);
    await userEvent.type(mem, '512M');
    await userEvent.click(screen.getByRole('button', { name: /save & apply/i }));
    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true));
    const put = calls.find((c) => c.method === 'PUT');
    expect(put?.url).toBe('/api/sites/aaaaaaaaaaaa/config');
    expect(put?.body).toMatchObject({ php: { memory_limit: '512M' }, custom_nginx: '' });
  });

  it('shows the line-level diagnostics when nginx rejects the rules', async () => {
    configError = { error: 'Invalid configuration', detail: 'unknown directive "bogus"', line: 3 };
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /configure blog/i }));
    await userEvent.click(await screen.findByRole('tab', { name: /nginx rules/i }));
    await userEvent.type(screen.getByLabelText('Custom Nginx rules'), 'bogus on;');
    await userEvent.click(screen.getByRole('button', { name: /save & apply/i }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Line 3');
    expect(alert).toHaveTextContent('unknown directive "bogus"');
  });

  it('shows the selected log and reloads it when the file changes', async () => {
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /configure blog/i }));
    await userEvent.click(await screen.findByRole('tab', { name: /logs/i }));
    expect(await screen.findByLabelText('Log output')).toHaveTextContent('boom line 2');
    await userEvent.selectOptions(screen.getByLabelText('Log file'), 'access');
    await waitFor(() => expect(calls.some((c) => c.url.includes('kind=access'))).toBe(true));
  });

  it('hides the PHP tab and log for static sites', async () => {
    sitesList = [{ ...site, runtime_kind: 'static', php_version: null }];
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /configure blog/i }));
    expect(screen.queryByRole('tab', { name: /php settings/i })).not.toBeInTheDocument();
    await userEvent.click(await screen.findByRole('tab', { name: /logs/i }));
    expect(screen.queryByRole('option', { name: /php error log/i })).not.toBeInTheDocument();
  });

  it('offers DNS and SSL shortcuts to admins only', async () => {
    const navigate = vi.fn();
    const { unmount } = render(<Sites pollMs={10_000} onNavigate={navigate} />);
    await screen.findByTestId('site-row-blog.example.com');
    expect(screen.queryByRole('button', { name: /configure dns/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /ssl/i })).not.toBeInTheDocument();
    unmount();

    admin = true;
    render(<Sites pollMs={10_000} onNavigate={navigate} />);
    await screen.findByTestId('site-row-blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /configure dns for blog/i }));
    expect(await screen.findByRole('dialog', { name: 'dns offer' })).toHaveTextContent('dns host blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /close offer/i }));
    await userEvent.click(screen.getByRole('button', { name: /ssl certificates for blog/i }));
    expect(navigate).toHaveBeenCalledWith('ssl');
  });

  it('opens the file explorer at the docroot when the server provides one', async () => {
    const openFiles = vi.fn();
    sitesList = [{ ...site, docroot: '/var/lib/wadm/sites/aaaaaaaaaaaa/public' }];
    render(<Sites pollMs={10_000} onOpenFiles={openFiles} />);
    await screen.findByTestId('site-row-blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /open files of blog/i }));
    expect(openFiles).toHaveBeenCalledWith('/var/lib/wadm/sites/aaaaaaaaaaaa/public');
  });

  it('has no Open Files button without a docroot', async () => {
    render(<Sites pollMs={10_000} onOpenFiles={vi.fn()} />);
    await screen.findByTestId('site-row-blog.example.com');
    expect(screen.queryByRole('button', { name: /open files/i })).not.toBeInTheDocument();
  });

  it('disables creation when Docker is unavailable', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => ({
        ok: true,
        status: 200,
        json: async () => (url === '/api/sites/runtimes' ? { ...catalog, docker_available: false } : []),
      })),
    );
    render(<Sites pollMs={10_000} />);
    expect(await screen.findByRole('alert')).toHaveTextContent(/docker is not available/i);
    expect(screen.getByRole('button', { name: /new site/i })).toBeDisabled();
  });

  it('displays aliases and HTTPS/HTTP badge in the sites table', async () => {
    sitesList = [
      { ...site, aliases: ['www.blog.example.com', 'm.blog.example.com'], ssl_enabled: true },
      { ...site, id: 'bbbbbbbbbbbb', domain: 'plain.example.com', ssl_enabled: false },
    ];
    render(<Sites pollMs={10_000} />);
    const httpsRow = await screen.findByTestId('site-row-blog.example.com');
    expect(within(httpsRow).getByText('www.blog.example.com, m.blog.example.com')).toBeInTheDocument();
    expect(within(httpsRow).getByText('HTTPS')).toBeInTheDocument();

    const httpRow = await screen.findByTestId('site-row-plain.example.com');
    expect(within(httpRow).getByText('HTTP')).toBeInTheDocument();
  });

  it('parses aliases when creating and updating a site', async () => {
    sitesList = [{ ...site, aliases: ['www.blog.example.com'] }];
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');

    await userEvent.click(screen.getByRole('button', { name: /new site/i }));
    await userEvent.type(screen.getByLabelText('Domain'), 'shop.example.org');
    await userEvent.type(screen.getByLabelText('Aliases'), 'www.shop.example.org, store.example.org');
    await userEvent.click(screen.getByRole('button', { name: /create site/i }));

    await waitFor(() => expect(calls.some((c) => c.url === '/api/sites' && c.method === 'POST')).toBe(true));
    const post = calls.find((c) => c.url === '/api/sites' && c.method === 'POST');
    expect(post?.body).toMatchObject({
      domain: 'shop.example.org',
      aliases: ['www.shop.example.org', 'store.example.org'],
    });

    await userEvent.click(screen.getByRole('button', { name: /switch runtime of blog/i }));
    const aliasesInput = screen.getByLabelText('Aliases');
    await userEvent.clear(aliasesInput);
    await userEvent.type(aliasesInput, 'outlet.example.com');
    await userEvent.click(screen.getByRole('button', { name: /apply runtime/i }));

    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true));
    const patch = calls.find((c) => c.method === 'PATCH');
    expect(patch?.body).toEqual({ aliases: ['outlet.example.com'] });
  });

  it('opens DNS setup after creating when admin checks the option', async () => {
    admin = true;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        const method = init?.method ?? 'GET';
        const body = init?.body ? JSON.parse(String(init.body)) : undefined;
        calls.push({ url, method, body });
        const json = (b: unknown, ok = true) => ({ ok, status: ok ? 200 : 400, json: async () => b });
        if (url === '/api/sites/runtimes') return json(catalog);
        if (url === '/api/sites' && method === 'GET') return json(sitesList);
        if (url === '/api/sites' && method === 'POST') {
          return json({ job_id: 'job-9', site: { ...site, id: 'cccccccccccc', domain: body.domain } }, true);
        }
        return json({}, false);
      }),
    );

    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /new site/i }));
    const dnsCheckbox = screen.getByRole('checkbox', { name: /open dns setup after creating/i });
    expect(dnsCheckbox).not.toBeChecked();
    await userEvent.click(dnsCheckbox);
    await userEvent.type(screen.getByLabelText('Domain'), 'fresh.example.org');
    await userEvent.click(screen.getByRole('button', { name: /create site/i }));

    expect(await screen.findByRole('dialog', { name: 'dns offer' })).toHaveTextContent('dns host fresh.example.org');
  });

  it('hides the Open DNS setup checkbox from non-admin operators', async () => {
    admin = false;
    render(<Sites pollMs={10_000} />);
    await screen.findByTestId('site-row-blog.example.com');
    await userEvent.click(screen.getByRole('button', { name: /new site/i }));
    expect(screen.queryByRole('checkbox', { name: /open dns setup after creating/i })).not.toBeInTheDocument();
  });
});
