import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as dnsApi from '../api/dns';
import DnsSetupButton from './DnsSetupButton';

const addToast = vi.fn();
vi.mock('../context/ToastContext', () => ({ useToast: () => ({ addToast }) }));

vi.mock('../api/dns', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/dns')>()),
  getProviders: vi.fn(),
  createPlan: vi.fn(),
  applyPlan: vi.fn(),
}));

const api = vi.mocked(dnsApi);

const plan: dnsApi.StoredPlan = {
  id: 'p1',
  zone_id: 'z',
  zone_name: 'example.com',
  kind: 'panel',
  status: 'pending',
  expires_at: 1,
  items: [
    {
      index: 0,
      desired: { type: 'A', name: 'panel.example.com', content: '203.0.113.5', ttl: 300, priority: null, proxied: false },
      action: { kind: 'create' },
      state: { kind: 'pending' },
    },
  ],
};

beforeEach(() => {
  vi.resetAllMocks();
  api.getProviders.mockResolvedValue([{ provider: 'cloudflare', connected: true }]);
});

describe('DnsSetupButton', () => {
  it('is hidden when Cloudflare is not connected', async () => {
    api.getProviders.mockResolvedValue([{ provider: 'cloudflare', connected: false }]);
    render(<DnsSetupButton domain="panel.example.com" onApplied={vi.fn()} />);
    await waitFor(() => expect(api.getProviders).toHaveBeenCalled());
    expect(screen.queryByRole('button', { name: /set up dns/i })).not.toBeInTheDocument();
  });

  it('is disabled until a domain is typed', async () => {
    render(<DnsSetupButton domain="  " onApplied={vi.fn()} />);
    expect(await screen.findByRole('button', { name: /set up dns/i })).toBeDisabled();
  });

  it('previews the plan, then applies only after the user confirms', async () => {
    api.createPlan.mockResolvedValue(plan);
    api.applyPlan.mockResolvedValue({ job_id: 'job-9' });
    const onApplied = vi.fn();
    render(<DnsSetupButton domain=" panel.example.com " onApplied={onApplied} />);

    await userEvent.click(await screen.findByRole('button', { name: /set up dns/i }));
    expect(api.createPlan).toHaveBeenCalledWith({ kind: 'panel', domain: 'panel.example.com' });
    expect(await screen.findByText('panel.example.com will point to 203.0.113.5')).toBeInTheDocument();
    expect(api.applyPlan).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole('button', { name: /apply changes/i }));
    await waitFor(() => expect(api.applyPlan).toHaveBeenCalledWith('p1', []));
    expect(onApplied).toHaveBeenCalledWith('job-9');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
  });

  it('cancelling the preview writes nothing', async () => {
    api.createPlan.mockResolvedValue(plan);
    render(<DnsSetupButton domain="panel.example.com" onApplied={vi.fn()} />);
    await userEvent.click(await screen.findByRole('button', { name: /set up dns/i }));
    await userEvent.click(await screen.findByRole('button', { name: /cancel/i }));
    expect(api.applyPlan).not.toHaveBeenCalled();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('shows the server explanation and the fix when planning fails', async () => {
    api.createPlan.mockRejectedValue(new dnsApi.DnsApiError('none of the connected Cloudflare domains covers it', 400, 'Check the value you entered and try again.'));
    render(<DnsSetupButton domain="panel.other.org" onApplied={vi.fn()} />);
    await userEvent.click(await screen.findByRole('button', { name: /set up dns/i }));
    await waitFor(() =>
      expect(addToast).toHaveBeenCalledWith(expect.stringContaining('none of the connected Cloudflare domains'), 'error'),
    );
    expect(addToast).toHaveBeenCalledWith(expect.stringContaining('Check the value you entered'), 'error');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
});
