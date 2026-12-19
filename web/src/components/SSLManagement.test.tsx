import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as dnsApi from '../api/dns';
import SSLManagement from './SSLManagement';

const openJobModal = vi.fn();
const trackJob = vi.fn();
// A stable function: the page refetches whenever addToast changes identity.
const addToast = vi.fn();
vi.mock('../context/ToastContext', () => ({ useToast: () => ({ addToast }) }));
vi.mock('../context/AuthContext', () => ({ useAuth: () => ({ isAdmin: () => true }) }));
vi.mock('../context/JobContext', () => ({ useJobs: () => ({ openJobModal, trackJob }) }));
vi.mock('../api/dns', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/dns')>()),
  getProviders: vi.fn(),
}));

const api = vi.mocked(dnsApi);

const config = {
  enabled: false,
  mode: 'lets_encrypt',
  domain: null,
  email: null,
  auto_renew: true,
  force_https: false,
  https_port: 8168,
  http_port: 80,
  updated_at: '2026-01-01T00:00:00Z',
};

let letsEncryptBodies: Array<Record<string, unknown>>;

function mockFetch(overrides: Record<string, unknown> = {}) {
  letsEncryptBodies = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url === '/api/ssl/config') {
        return { ok: true, json: async () => ({ config: { ...config, ...overrides }, cert_exists: false, is_expired: false }) };
      }
      if (url === '/api/ssl/letsencrypt') {
        letsEncryptBodies.push(JSON.parse(String(init?.body)));
        return { ok: true, json: async () => ({ job_id: 'job-1' }) };
      }
      return { ok: false, json: async () => ({}) };
    }),
  );
}

async function fillForm(domain: string) {
  await userEvent.type(await screen.findByPlaceholderText('panel.example.com'), domain);
  await userEvent.type(screen.getByPlaceholderText('admin@example.com'), 'admin@example.com');
}

const submit = () => userEvent.click(screen.getByRole('button', { name: /issue let/i }));

beforeEach(() => {
  vi.resetAllMocks();
  openJobModal.mockReset();
  trackJob.mockReset();
  api.getProviders.mockResolvedValue([{ provider: 'cloudflare', connected: true }]);
  mockFetch();
});

describe('SSLManagement Let’s Encrypt form', () => {
  it('hides the Cloudflare validation option until a provider is connected', async () => {
    api.getProviders.mockResolvedValue([{ provider: 'cloudflare', connected: false }]);
    render(<SSLManagement />);
    await screen.findByPlaceholderText('panel.example.com');
    await waitFor(() => expect(api.getProviders).toHaveBeenCalled());
    expect(screen.queryByLabelText(/use cloudflare to validate/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/advanced/i)).not.toBeInTheDocument();
  });

  it('sends the default HTTP-01 request when the switch is off', async () => {
    render(<SSLManagement />);
    await fillForm('panel.example.com');
    await submit();
    await waitFor(() => expect(letsEncryptBodies).toHaveLength(1));
    expect(letsEncryptBodies[0]).toEqual({ domain: 'panel.example.com', email: 'admin@example.com' });
  });

  it('sends challenge dns-01 when the Cloudflare switch is on', async () => {
    render(<SSLManagement />);
    await fillForm('panel.example.com');
    await userEvent.click(await screen.findByLabelText(/use cloudflare to validate \(no open port 80 needed\)/i));
    await submit();
    await waitFor(() => expect(letsEncryptBodies).toHaveLength(1));
    expect(letsEncryptBodies[0]).toEqual({ domain: 'panel.example.com', email: 'admin@example.com', challenge: 'dns-01' });
    expect(openJobModal).toHaveBeenCalledWith('job-1', expect.stringContaining('panel.example.com'));
  });

  it('wildcard forces dns-01 and prefixes the domain', async () => {
    render(<SSLManagement />);
    await fillForm('example.com');
    await userEvent.click(await screen.findByText(/advanced/i));
    const wildcard = screen.getByLabelText(/wildcard certificate/i);
    await userEvent.click(wildcard);

    const dnsSwitch = screen.getByLabelText(/use cloudflare to validate/i);
    expect(dnsSwitch).toBeChecked();
    expect(dnsSwitch).toBeDisabled();

    await submit();
    await waitFor(() => expect(letsEncryptBodies).toHaveLength(1));
    expect(letsEncryptBodies[0]).toEqual({ domain: '*.example.com', email: 'admin@example.com', challenge: 'dns-01' });
  });

  it('does not double the wildcard prefix when the user typed it', async () => {
    render(<SSLManagement />);
    await fillForm('*.example.com');
    await userEvent.click(await screen.findByText(/advanced/i));
    await userEvent.click(screen.getByLabelText(/wildcard certificate/i));
    await submit();
    await waitFor(() => expect(letsEncryptBodies).toHaveLength(1));
    expect(letsEncryptBodies[0].domain).toBe('*.example.com');
  });

  it('restores wildcard and dns-01 from the stored configuration', async () => {
    mockFetch({ domain: '*.example.com', email: 'admin@example.com', challenge: 'dns-01' });
    render(<SSLManagement />);
    await userEvent.click(await screen.findByText(/advanced/i));
    expect(await screen.findByLabelText(/wildcard certificate/i)).toBeChecked();
    expect(screen.getByPlaceholderText('panel.example.com')).toHaveValue('example.com');
  });
});

describe('SSLManagement Domain Certificates (SNI)', () => {
  it('lists existing domain certificates', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url === '/api/ssl/config') {
          return { ok: true, json: async () => ({ config, cert_exists: false, is_expired: false }) };
        }
        if (url === '/api/ssl/certificates') {
          return {
            ok: true,
            json: async () => [
              {
                id: 'cert-1',
                domain: 'app.example.com',
                mode: 'self_signed',
                cert_path: '/tmp/fullchain.pem',
                key_path: '/tmp/privkey.pem',
                issuer: 'WADM Self-Signed CA',
                expires_at: 1893456000,
                challenge: 'http-01',
                auto_renew: true,
                created_at: '2026-01-01T00:00:00Z',
                updated_at: '2026-01-01T00:00:00Z',
              },
            ],
          };
        }
        return { ok: false, json: async () => ({}) };
      }),
    );

    render(<SSLManagement />);
    expect(await screen.findByText('Domain Certificates (SNI)')).toBeInTheDocument();
    expect(await screen.findByText('app.example.com')).toBeInTheDocument();
    expect(screen.getByText('WADM Self-Signed CA')).toBeInTheDocument();
    expect(screen.getByText('2030-01-01')).toBeInTheDocument();
  });

  it('creates a self-signed domain certificate and refreshes the list', async () => {
    const certs: Array<Record<string, unknown>> = [];
    const postBodies: Array<Record<string, unknown>> = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === '/api/ssl/config') {
          return { ok: true, json: async () => ({ config, cert_exists: false, is_expired: false }) };
        }
        if (url === '/api/ssl/certificates' && (!init?.method || init.method === 'GET')) {
          return { ok: true, json: async () => certs };
        }
        if (url === '/api/ssl/certificates' && init?.method === 'POST') {
          const body = JSON.parse(String(init.body));
          postBodies.push(body);
          const created = {
            id: 'cert-new',
            domain: body.domain,
            mode: body.mode,
            cert_path: '/tmp/c.pem',
            key_path: '/tmp/k.pem',
            issuer: 'WADM Self-Signed CA',
            expires_at: 1893456000,
            challenge: 'http-01',
            auto_renew: true,
            created_at: '2026-01-01T00:00:00Z',
            updated_at: '2026-01-01T00:00:00Z',
          };
          certs.push(created);
          return { ok: true, json: async () => created };
        }
        return { ok: false, json: async () => ({}) };
      }),
    );

    render(<SSLManagement />);
    await userEvent.type(await screen.findByLabelText(/sni domain/i), 'shop.example.com');
    await userEvent.click(screen.getByRole('button', { name: /add domain certificate/i }));

    await waitFor(() => expect(postBodies).toHaveLength(1));
    expect(postBodies[0]).toEqual({ domain: 'shop.example.com', mode: 'self_signed' });
    expect(await screen.findByText('shop.example.com')).toBeInTheDocument();
  });

  it('deletes a domain certificate and refreshes the list', async () => {
    let certs = [
      {
        id: 'cert-del',
        domain: 'delete-me.example.com',
        mode: 'self_signed',
        cert_path: '/tmp/c.pem',
        key_path: '/tmp/k.pem',
        issuer: 'WADM Self-Signed CA',
        expires_at: 1893456000,
        challenge: 'http-01',
        auto_renew: true,
        created_at: '2026-01-01T00:00:00Z',
        updated_at: '2026-01-01T00:00:00Z',
      },
    ];
    const deletedUrls: string[] = [];

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === '/api/ssl/config') {
          return { ok: true, json: async () => ({ config, cert_exists: false, is_expired: false }) };
        }
        if (url === '/api/ssl/certificates' && (!init?.method || init.method === 'GET')) {
          return { ok: true, json: async () => certs };
        }
        if (url === '/api/ssl/certificates/cert-del' && init?.method === 'DELETE') {
          deletedUrls.push(url);
          certs = [];
          return { ok: true, json: async () => ({ status: 'deleted' }) };
        }
        return { ok: false, json: async () => ({}) };
      }),
    );

    render(<SSLManagement />);
    expect(await screen.findByText('delete-me.example.com')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /delete delete-me\.example\.com/i }));

    await waitFor(() => expect(deletedUrls).toEqual(['/api/ssl/certificates/cert-del']));
    await waitFor(() => expect(screen.queryByText('delete-me.example.com')).not.toBeInTheDocument());
  });

  it('requests a per-domain Let’s Encrypt certificate with per_domain: true and tracks the job', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === '/api/ssl/config') {
          return { ok: true, json: async () => ({ config, cert_exists: false, is_expired: false }) };
        }
        if (url === '/api/ssl/certificates') {
          return { ok: true, json: async () => [] };
        }
        if (url === '/api/ssl/letsencrypt' && init?.method === 'POST') {
          letsEncryptBodies.push(JSON.parse(String(init.body)));
          return { ok: true, json: async () => ({ job_id: 'job-sni-1' }) };
        }
        return { ok: false, json: async () => ({}) };
      }),
    );

    render(<SSLManagement />);
    await userEvent.type(await screen.findByLabelText(/sni domain/i), '*.app.example.com');
    await userEvent.selectOptions(screen.getByLabelText(/certificate mode/i), 'lets_encrypt');
    await userEvent.type(screen.getByLabelText(/contact email/i), 'ops@example.com');
    await userEvent.selectOptions(screen.getByLabelText(/challenge type/i), 'dns-01');
    await userEvent.click(screen.getByRole('button', { name: /add domain certificate/i }));

    await waitFor(() => expect(letsEncryptBodies).toHaveLength(1));
    expect(letsEncryptBodies[0]).toEqual({
      domain: '*.app.example.com',
      email: 'ops@example.com',
      challenge: 'dns-01',
      per_domain: true,
    });
    expect(trackJob).toHaveBeenCalledWith('job-sni-1', expect.stringContaining('*.app.example.com'));
  });
});
