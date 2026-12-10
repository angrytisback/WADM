import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AppStore } from './AppStore';

const trackJob = vi.fn();
let admin = true;

vi.mock('../context/ToastContext', () => ({ useToast: () => ({ addToast: vi.fn() }) }));
vi.mock('../context/JobContext', () => ({ useJobs: () => ({ trackJob }) }));
vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({ canOperate: () => true, isAdmin: () => admin }),
}));
vi.mock('../context/ModalContext', () => ({ useModal: () => ({ confirm: vi.fn() }) }));
vi.mock('./DnsSetupOffer', () => ({
  default: ({ domain, onClose }: { domain: string; onClose: () => void }) => (
    <div role="dialog" aria-label="dns offer">
      offer for {domain}
      <button onClick={onClose}>close offer</button>
    </div>
  ),
}));

const mailTemplate = {
  id: 'mailserver',
  name: 'Mailserver & Webmail',
  description: 'mail',
  icon: '',
  default_access_mode: 'path',
  ports: {
    internal_web_port: 80,
    exposed_network_ports: [{ port: 25, protocol: 'TCP', reason: 'SMTP' }],
  },
};
const cloudTemplate = {
  id: 'nextcloud',
  name: 'Nextcloud',
  description: 'cloud',
  icon: '',
  default_access_mode: 'path',
  ports: { internal_web_port: 80, exposed_network_ports: [] },
};

let jobPolls: string[];
let installBodies: Array<Record<string, unknown>>;

function mockApi() {
  jobPolls = ['running', 'completed'];
  installBodies = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const json = (body: unknown, ok = true) => ({ ok, status: ok ? 200 : 400, json: async () => body });
      if (url === '/api/apps') return json([mailTemplate, cloudTemplate]);
      if (url === '/api/apps/status') return json([]);
      if (url === '/api/apps/install') {
        const body = JSON.parse(String(init?.body));
        installBodies.push(body);
        return json({ job_id: `job-${body.id}`, status: 'accepted' });
      }
      if (url.startsWith('/api/jobs/')) {
        const status = jobPolls.length > 1 ? jobPolls.shift() : jobPolls[0];
        return json({ id: url.split('/').pop(), status });
      }
      return json({}, false);
    }),
  );
}

beforeEach(() => {
  admin = true;
  trackJob.mockReset();
  mockApi();
});
afterEach(() => vi.unstubAllGlobals());

async function openInstall(name: RegExp) {
  await screen.findByText(name);
  const buttons = await screen.findAllByRole('button', { name: /deploy \/ install/i });
  // Templates render in order: mailserver first, nextcloud second.
  await userEvent.click(buttons[/mail/i.test(name.source) ? 0 : 1]);
}

describe('AppStore mail server install', () => {
  it('requires a mail domain before the mail server can be deployed', async () => {
    render(<AppStore jobPollMs={5} />);
    await openInstall(/Mailserver/);

    await userEvent.click(await screen.findByRole('checkbox'));
    const deploy = screen.getByRole('button', { name: /confirm & deploy/i });
    expect(deploy).toBeDisabled();

    const field = screen.getByLabelText(/mail domain/i);
    await userEvent.type(field, 'localhost');
    expect(deploy).toBeDisabled();

    await userEvent.clear(field);
    await userEvent.type(field, ' Example.com ');
    expect(deploy).toBeEnabled();
    await userEvent.click(deploy);

    await waitFor(() => expect(installBodies).toHaveLength(1));
    expect(installBodies[0]).toMatchObject({ id: 'mailserver', access_mode: 'path', domain: 'Example.com' });
  });

  it('offers DNS setup once, after the mail server job has completed', async () => {
    render(<AppStore jobPollMs={5} />);
    await openInstall(/Mailserver/);
    await userEvent.click(await screen.findByRole('checkbox'));
    await userEvent.type(screen.getByLabelText(/mail domain/i), 'example.com');
    await userEvent.click(screen.getByRole('button', { name: /confirm & deploy/i }));

    expect(await screen.findByRole('dialog', { name: 'dns offer' })).toHaveTextContent('offer for example.com');
    await userEvent.click(screen.getByRole('button', { name: /close offer/i }));
    await new Promise((r) => setTimeout(r, 40));
    expect(screen.queryByRole('dialog', { name: 'dns offer' })).not.toBeInTheDocument();
  });

  it('does not offer DNS setup when the mail server job fails', async () => {
    jobPolls = ['running', 'failed'];
    render(<AppStore jobPollMs={5} />);
    await openInstall(/Mailserver/);
    await userEvent.click(await screen.findByRole('checkbox'));
    await userEvent.type(screen.getByLabelText(/mail domain/i), 'example.com');
    await userEvent.click(screen.getByRole('button', { name: /confirm & deploy/i }));
    await waitFor(() => expect(installBodies).toHaveLength(1));
    await new Promise((r) => setTimeout(r, 80));
    expect(screen.queryByRole('dialog', { name: 'dns offer' })).not.toBeInTheDocument();
  });

  it('does not offer DNS setup to non-admins', async () => {
    admin = false;
    render(<AppStore jobPollMs={5} />);
    await openInstall(/Mailserver/);
    await userEvent.click(await screen.findByRole('checkbox'));
    await userEvent.type(screen.getByLabelText(/mail domain/i), 'example.com');
    await userEvent.click(screen.getByRole('button', { name: /confirm & deploy/i }));
    await waitFor(() => expect(installBodies).toHaveLength(1));
    await new Promise((r) => setTimeout(r, 80));
    expect(screen.queryByRole('dialog', { name: 'dns offer' })).not.toBeInTheDocument();
  });

  it('never offers DNS setup for other apps', async () => {
    render(<AppStore jobPollMs={5} />);
    await openInstall(/Nextcloud/);
    expect(screen.queryByLabelText(/mail domain/i)).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /confirm & deploy/i }));
    await waitFor(() => expect(installBodies).toHaveLength(1));
    await new Promise((r) => setTimeout(r, 80));
    expect(screen.queryByRole('dialog', { name: 'dns offer' })).not.toBeInTheDocument();
  });
});
