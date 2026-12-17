import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as dnsApi from '../api/dns';
import DnsSetupOffer from './DnsSetupOffer';

vi.mock('../context/ToastContext', () => ({ useToast: () => ({ addToast: vi.fn() }) }));

vi.mock('../api/dns', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/dns')>()),
  getProviders: vi.fn(),
  connectCloudflare: vi.fn(),
  createPlan: vi.fn(),
  applyPlan: vi.fn(),
  getPlan: vi.fn(),
  verifyPlan: vi.fn(),
  updateMailserverStack: vi.fn(),
}));

const api = vi.mocked(dnsApi);

const record = { type: 'MX', name: 'example.com', content: 'mail.example.com', ttl: 300, priority: 10, proxied: false };
const plan = (status: dnsApi.PlanStatus): dnsApi.StoredPlan => ({
  id: 'p1',
  zone_id: 'z',
  zone_name: 'example.com',
  kind: 'mail',
  status,
  expires_at: 1,
  items: [{ index: 0, desired: record, action: { kind: 'create' }, state: { kind: status === 'applied' ? 'created' : 'pending' } }],
});

function renderOffer(onClose = vi.fn()) {
  render(<DnsSetupOffer appId="mailserver" domain="example.com" onClose={onClose} pollMs={5} />);
  return onClose;
}

beforeEach(() => {
  vi.resetAllMocks();
  api.getProviders.mockResolvedValue([{ provider: 'cloudflare', connected: true }]);
  api.createPlan.mockResolvedValue(plan('pending'));
});

describe('DnsSetupOffer', () => {
  it('plans host records for a plain site domain', async () => {
    render(<DnsSetupOffer appId="site-abc" kind="host" domain="blog.example.com" onClose={vi.fn()} pollMs={5} />);
    await waitFor(() => expect(api.createPlan).toHaveBeenCalledWith({ kind: 'panel', domain: 'blog.example.com' }));
    expect(await screen.findByRole('button', { name: /apply changes/i })).toBeInTheDocument();
  });

  it('shows the connect step first when Cloudflare is not connected', async () => {
    api.getProviders.mockResolvedValue([{ provider: 'cloudflare', connected: false }]);
    api.connectCloudflare.mockResolvedValue({ zones: [{ id: 'z', name: 'example.com' }] });
    renderOffer();

    expect(await screen.findByLabelText(/api token/i)).toBeInTheDocument();
    expect(api.createPlan).not.toHaveBeenCalled();

    await userEvent.type(screen.getByLabelText(/api token/i), 'tok');
    await userEvent.click(screen.getByRole('button', { name: /^connect$/i }));
    await waitFor(() => expect(api.createPlan).toHaveBeenCalledWith({ kind: 'mail', domain: 'example.com' }));
    expect(await screen.findByRole('button', { name: /apply changes/i })).toBeInTheDocument();
  });

  it('goes straight to the preview when already connected', async () => {
    renderOffer();
    expect(await screen.findByText(/Mail for example.com will be delivered to mail.example.com/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/api token/i)).not.toBeInTheDocument();
    expect(api.createPlan).toHaveBeenCalledWith({ kind: 'mail', domain: 'example.com' });
    expect(api.applyPlan).not.toHaveBeenCalled();
  });

  it('applies, follows the job to the end and then shows the checklist', async () => {
    api.applyPlan.mockResolvedValue({ job_id: 'j1' });
    api.getPlan.mockResolvedValueOnce(plan('applying')).mockResolvedValue(plan('applied'));
    api.verifyPlan.mockResolvedValue({
      checks: [{ id: 'records_visible:MX', label: 'MX records are visible in public DNS', status: 'ok' }],
    });
    renderOffer();

    await userEvent.click(await screen.findByRole('button', { name: /apply changes/i }));
    expect(api.applyPlan).toHaveBeenCalledWith('p1', []);
    expect(await screen.findByText('MX records are visible in public DNS')).toBeInTheDocument();
    expect(api.verifyPlan).toHaveBeenCalledWith('p1');
  });

  it('shows the exact manual text for the reverse DNS entry', async () => {
    api.applyPlan.mockResolvedValue({ job_id: 'j1' });
    api.getPlan.mockResolvedValue(plan('applied'));
    api.verifyPlan.mockResolvedValue({
      checks: [
        {
          id: 'ptr_matches',
          label: 'Reverse DNS (PTR) of the server matches the mail host',
          status: 'manual',
          fix: 'Ask your hosting provider to set the reverse DNS (PTR) of 203.0.113.5 to mail.example.com.',
        },
        { id: 'webmail_link', label: 'Open webmail', status: 'manual', link: '/apps/mailserver/' },
      ],
    });
    renderOffer();
    await userEvent.click(await screen.findByRole('button', { name: /apply changes/i }));

    expect(await screen.findByText(/Ask your hosting provider to set the reverse DNS \(PTR\) of 203\.0\.113\.5 to mail\.example\.com\./)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /open webmail/i })).toHaveAttribute('href', '/apps/mailserver/');
  });

  it('offers the stack update when the installed mail server cannot keep DKIM keys', async () => {
    api.createPlan
      .mockRejectedValueOnce(new dnsApi.DnsApiError('The installed mail stack cannot keep its DKIM keys', 409, 'update_mailserver_stack'))
      .mockResolvedValue(plan('pending'));
    api.updateMailserverStack.mockResolvedValue({ status: 'accepted', job_id: 'j2' });
    renderOffer();

    await userEvent.click(await screen.findByRole('button', { name: /update the mail server/i }));
    expect(api.updateMailserverStack).toHaveBeenCalled();
    await userEvent.click(await screen.findByRole('button', { name: /continue/i }));
    expect(await screen.findByRole('button', { name: /apply changes/i })).toBeInTheDocument();
  });

  it('explains what to do when the mail server is not running', async () => {
    api.createPlan.mockRejectedValue(new dnsApi.DnsApiError('The mail server is not running', 409, 'Start the Mailserver app, wait a minute, then try again.'));
    const onClose = renderOffer();
    expect(await screen.findByText('The mail server is not running')).toBeInTheDocument();
    expect(screen.getByText(/Start the Mailserver app/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /close/i }));
    expect(onClose).toHaveBeenCalled();
  });

  it('can be dismissed with Not now before anything is written', async () => {
    api.getProviders.mockResolvedValue([{ provider: 'cloudflare', connected: false }]);
    const onClose = renderOffer();
    await userEvent.click(await screen.findByRole('button', { name: /not now/i }));
    expect(onClose).toHaveBeenCalled();
    expect(api.applyPlan).not.toHaveBeenCalled();
  });
});
