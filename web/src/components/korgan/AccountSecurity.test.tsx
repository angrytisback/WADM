import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ModalProvider } from '../../context/ModalContext';
import AccountSecurity from './AccountSecurity';

const auth = vi.hoisted(() => ({
  state: {} as Record<string, unknown>,
  scheduleDeletion: vi.fn(),
}));

vi.mock('../../context/KorganAuthContext', () => ({
  useKorganAuth: () => auth.state,
}));

vi.mock('../../api/korgan', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../api/korgan')>()),
  listPasskeys: vi.fn(async () => []),
  listSessions: vi.fn(async () => []),
}));

function setAuth(overrides: Record<string, unknown> = {}) {
  auth.state = {
    user: { id: 'u1', username: 'alice', email: 'alice@example.com', status: 'active' },
    pendingDeletion: null,
    refreshProfile: vi.fn(async () => undefined),
    refreshSession: vi.fn(async () => undefined),
    scheduleDeletion: auth.scheduleDeletion,
    cancelDeletion: vi.fn(async () => undefined),
    // Run the action directly, as the real helper does when no step-up is needed.
    executeWithStepUp: async (action: () => Promise<unknown>) => action(),
    ...overrides,
  };
}

function renderPage() {
  return render(
    <ModalProvider>
      <AccountSecurity />
    </ModalProvider>,
  );
}

describe('AccountSecurity account deletion', () => {
  beforeEach(() => {
    auth.scheduleDeletion.mockReset();
    auth.scheduleDeletion.mockResolvedValue({ grace_days: 30 });
    setAuth();
  });

  it('asks for confirmation and does not call the API until it is given', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: 'Delete Account' }));

    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('Schedule Account Deletion');
    expect(dialog).toHaveTextContent('30-day grace period');
    expect(auth.scheduleDeletion).not.toHaveBeenCalled();
  });

  it('schedules deletion after the user confirms', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: 'Delete Account' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Schedule Deletion' }));

    await waitFor(() => expect(auth.scheduleDeletion).toHaveBeenCalledTimes(1));
    expect(await screen.findByText('Account deletion has been scheduled.')).toBeInTheDocument();
  });

  it('does nothing when the user cancels the confirmation', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: 'Delete Account' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Cancel' }));

    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(auth.scheduleDeletion).not.toHaveBeenCalled();
    expect(screen.queryByText('Account deletion has been scheduled.')).not.toBeInTheDocument();
  });

  it('hides the delete button while a deletion is already pending', async () => {
    setAuth({
      pendingDeletion: { deletion_scheduled_at: '2030-01-01T00:00:00Z', grace_days: 30 },
    });
    renderPage();

    expect(await screen.findByText(/Pending Deletion/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Delete Account' })).not.toBeInTheDocument();
  });
});
