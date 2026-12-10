import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as dnsApi from '../api/dns';
import SSLManagement from './SSLManagement';

const openJobModal = vi.fn();
// A stable function: the page refetches whenever addToast changes identity.
const addToast = vi.fn();
vi.mock('../context/ToastContext', () => ({ useToast: () => ({ addToast }) }));
vi.mock('../context/AuthContext', () => ({ useAuth: () => ({ isAdmin: () => true }) }));
vi.mock('../context/JobContext', () => ({ useJobs: () => ({ openJobModal }) }));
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
