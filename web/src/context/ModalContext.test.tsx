import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ModalProvider, useModal } from './ModalContext';

function Harness({ onResult }: { onResult: (ok: boolean) => void }) {
  const { confirm } = useModal();
  return (
    <button
      type="button"
      onClick={async () => {
        const ok = await confirm({
          title: 'Delete everything',
          message: 'This cannot be undone.',
          confirmText: 'Yes, delete',
          type: 'danger',
        });
        onResult(ok);
      }}
    >
      open
    </button>
  );
}

function renderHarness() {
  const onResult = vi.fn();
  render(
    <ModalProvider>
      <Harness onResult={onResult} />
    </ModalProvider>,
  );
  return onResult;
}

describe('ModalProvider.confirm', () => {
  it('renders no dialog until confirm() is called', () => {
    renderHarness();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('shows the title, message and custom confirm label in an open dialog', async () => {
    renderHarness();
    await userEvent.click(screen.getByRole('button', { name: 'open' }));

    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveAttribute('open');
    expect(dialog).toHaveTextContent('Delete everything');
    expect(dialog).toHaveTextContent('This cannot be undone.');
    expect(screen.getByRole('button', { name: 'Yes, delete' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeInTheDocument();
  });

  it('resolves true and closes when confirmed', async () => {
    const onResult = renderHarness();
    await userEvent.click(screen.getByRole('button', { name: 'open' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Yes, delete' }));

    await waitFor(() => expect(onResult).toHaveBeenCalledWith(true));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('resolves false and closes when cancelled', async () => {
    const onResult = renderHarness();
    await userEvent.click(screen.getByRole('button', { name: 'open' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Cancel' }));

    await waitFor(() => expect(onResult).toHaveBeenCalledWith(false));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('treats the native cancel event (Escape) as a rejection', async () => {
    const onResult = renderHarness();
    await userEvent.click(screen.getByRole('button', { name: 'open' }));
    const dialog = await screen.findByRole('dialog');

    fireEvent(dialog, new Event('cancel', { cancelable: true }));

    await waitFor(() => expect(onResult).toHaveBeenCalledWith(false));
    expect(onResult).not.toHaveBeenCalledWith(true);
  });
});

describe('useModal', () => {
  it('throws a clear error outside of a ModalProvider', () => {
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    expect(() => render(<Harness onResult={() => undefined} />)).toThrow(
      'useModal must be used within a ModalProvider',
    );
    consoleError.mockRestore();
  });
});
