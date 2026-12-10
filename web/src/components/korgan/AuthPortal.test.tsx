import { render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import AuthPortal from './AuthPortal';
import * as korganApi from '../../api/korgan';

vi.mock('../../context/KorganAuthContext', () => ({
  useKorganAuth: () => ({
    error: null,
    clearError: vi.fn(),
    login: vi.fn(),
    verifyMfa: vi.fn(),
    loginWithPasskey: vi.fn(),
    register: vi.fn(),
    mfaPending: null,
    clearMfaPending: vi.fn(),
  }),
}));

vi.mock('../../api/korgan', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../api/korgan')>()),
  getRegistrationStatus: vi.fn(),
}));

const status = vi.mocked(korganApi.getRegistrationStatus);

function renderPortal() {
  return render(<AuthPortal wadmLoginForm={<div>wadm form</div>} />);
}

describe('AuthPortal self-registration tab', () => {
  beforeEach(() => {
    status.mockReset();
  });

  it('shows the Create Account tab once the server reports registration is open', async () => {
    status.mockResolvedValue({ registration_open: true });
    renderPortal();

    expect(await screen.findByRole('button', { name: 'Create Account' })).toBeInTheDocument();
  });

  it('hides the tab while registration is closed', async () => {
    status.mockResolvedValue({ registration_open: false });
    renderPortal();

    await waitFor(() => expect(status).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole('button', { name: 'Create Account' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'IAM Account' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'WADM System Admin' })).toBeInTheDocument();
  });

  it('hides the tab when the status cannot be determined (older server or network error)', async () => {
    status.mockRejectedValue(new Error('404'));
    renderPortal();

    await waitFor(() => expect(status).toHaveBeenCalledTimes(1));
    expect(screen.queryByRole('button', { name: 'Create Account' })).not.toBeInTheDocument();
  });
});
