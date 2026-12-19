import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ModalProvider } from '../context/ModalContext';
import * as dnsApi from '../api/dns';
import DnsManagement from './DnsManagement';

vi.mock('../context/ToastContext', () => ({ useToast: () => ({ addToast: vi.fn() }) }));

vi.mock('../api/dns', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/dns')>()),
  getProviders: vi.fn(),
  connectCloudflare: vi.fn(),
  disconnectCloudflare: vi.fn(),
  connectProvider: vi.fn(),
  disconnectProvider: vi.fn(),
  getZones: vi.fn(),
  getRecords: vi.fn(),
}));

const api = vi.mocked(dnsApi);
const zone = { id: 'zone1', name: 'example.com' };

function renderPage() {
  return render(
    <ModalProvider>
      <DnsManagement />
    </ModalProvider>,
  );
}

beforeEach(() => {
  vi.resetAllMocks();
  api.getProviders.mockResolvedValue([{ provider: 'cloudflare', connected: false }]);
  api.getZones.mockResolvedValue([zone]);
  api.getRecords.mockResolvedValue([]);
});

describe('DnsManagement', () => {
  it('shows a single token field with help when not connected', async () => {
    renderPage();

    expect(await screen.findByLabelText(/api token/i)).toBeInTheDocument();
    expect(screen.getByText(/Zone → DNS → Edit/)).toBeInTheDocument();
    expect(screen.getByText(/Zone → Zone → Read/)).toBeInTheDocument();
    const link = screen.getByRole('link', { name: /create a token/i });
    expect(link).toHaveAttribute('href', 'https://dash.cloudflare.com/profile/api-tokens');
    expect(screen.queryAllByRole('textbox')).toHaveLength(0); // the token is a masked password field
  });

  it('connecting shows the zones and no longer holds the token', async () => {
    api.connectCloudflare.mockResolvedValue({ zones: [zone] });
    renderPage();

    await userEvent.type(await screen.findByLabelText(/api token/i), 'cf-secret-token');
    await userEvent.click(screen.getByRole('button', { name: /connect/i }));

    expect(api.connectCloudflare).toHaveBeenCalledWith('cf-secret-token');
    expect(await screen.findByText('example.com')).toBeInTheDocument();
    expect(screen.queryByLabelText(/api token/i)).not.toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain('cf-secret-token');
  });

  it('shows the server error together with its fix text', async () => {
    api.connectCloudflare.mockRejectedValue(
      new dnsApi.DnsApiError('The API token lacks permission', 400, 'Add Zone → DNS → Edit to the token.'),
    );
    renderPage();

    await userEvent.type(await screen.findByLabelText(/api token/i), 'tok');
    await userEvent.click(screen.getByRole('button', { name: /connect/i }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('The API token lacks permission');
    expect(alert).toHaveTextContent('Add Zone → DNS → Edit to the token.');
  });

  it('marks WADM-managed records in the table', async () => {
    api.getProviders.mockResolvedValue([{ provider: 'cloudflare', connected: true }]);
    api.getRecords.mockResolvedValue([
      { id: '1', type: 'A', name: 'a.example.com', content: '203.0.113.1', ttl: 300, priority: null, proxied: false, managed: false },
      { id: '2', type: 'MX', name: 'example.com', content: 'mail.example.com', ttl: 300, priority: 10, proxied: false, managed: true },
    ]);
    renderPage();

    const rowA = (await screen.findByText('a.example.com')).closest('tr')!;
    const rowMx = screen.getByText('mail.example.com').closest('tr')!;
    expect(within(rowA).queryByText('WADM')).not.toBeInTheDocument();
    expect(within(rowMx).getByText('WADM')).toBeInTheDocument();
    expect(api.getRecords).toHaveBeenCalledWith('zone1');
  });

  it('asks for confirmation before disconnecting', async () => {
    api.getProviders.mockResolvedValue([{ provider: 'cloudflare', connected: true }]);
    api.disconnectCloudflare.mockResolvedValue({ status: 'disconnected' });
    renderPage();

    await userEvent.click(await screen.findByRole('button', { name: /disconnect/i }));
    await userEvent.click(await screen.findByRole('button', { name: 'Cancel' }));
    expect(api.disconnectCloudflare).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole('button', { name: /disconnect/i }));
    await userEvent.click(await screen.findByRole('button', { name: 'Disconnect Cloudflare' }));
    await waitFor(() => expect(api.disconnectCloudflare).toHaveBeenCalledTimes(1));
    expect(await screen.findByLabelText(/api token/i)).toBeInTheDocument();
  });

  it('switches to Hetzner DNS and connects using connectProvider', async () => {
    api.getProviders.mockResolvedValue([
      { provider: 'cloudflare', connected: false },
      { provider: 'hetzner', connected: false },
    ]);
    api.connectProvider.mockResolvedValue({ zones: [zone] });
    renderPage();

    await userEvent.click(await screen.findByRole('button', { name: 'Hetzner DNS' }));
    expect(screen.getByText(/Connect Hetzner DNS/i)).toBeInTheDocument();
    const link = screen.getByRole('link', { name: /create a token/i });
    expect(link).toHaveAttribute('href', 'https://dns.hetzner.com/settings/api-token');

    await userEvent.type(screen.getByLabelText(/api token/i), 'hz-secret-token');
    await userEvent.click(screen.getByRole('button', { name: /^connect$/i }));

    expect(api.connectProvider).toHaveBeenCalledWith('hetzner', 'hz-secret-token');
    expect(await screen.findByText('Hetzner DNS connected')).toBeInTheDocument();
    expect(screen.getByText('example.com')).toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain('hz-secret-token');
  });

  it('shows Hetzner DNS when connected and disconnects using disconnectProvider', async () => {
    api.getProviders.mockResolvedValue([
      { provider: 'cloudflare', connected: false },
      { provider: 'hetzner', connected: true },
    ]);
    api.disconnectProvider.mockResolvedValue({ status: 'disconnected' });
    renderPage();

    expect(await screen.findByText('Hetzner DNS connected')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /disconnect/i }));
    await userEvent.click(await screen.findByRole('button', { name: 'Disconnect Hetzner DNS' }));
    await waitFor(() => expect(api.disconnectProvider).toHaveBeenCalledWith('hetzner'));
    expect(await screen.findByLabelText(/api token/i)).toBeInTheDocument();
  });
});
