import { beforeEach, describe, expect, it, vi } from 'vitest';
import { checkAndSyncServerCache } from './cacheSync';

describe('cacheSync', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('stores baseline build_id and auth_epoch on first load without reloading', async () => {
    const reload = vi.fn();
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ status: 'ok', build_id: 'b1', auth_epoch: 1 }), {
          status: 200,
        }),
      ),
    );

    const reloaded = await checkAndSyncServerCache(reload);
    expect(reloaded).toBe(false);
    expect(reload).not.toHaveBeenCalled();
    expect(localStorage.getItem('wadm_build_id')).toBe('b1');
    expect(localStorage.getItem('wadm_auth_epoch')).toBe('1');
  });

  it('clears UI caches while preserving user auth keys when build_id changes', async () => {
    localStorage.setItem('wadm_build_id', 'b1');
    localStorage.setItem('wadm_auth_epoch', '1');
    localStorage.setItem('korgan_session_hint', '1');
    localStorage.setItem('wadm:ui_layout:admin', '{"sidebar_order":[]}');
    localStorage.setItem('wadm_system_logs', '[]');
    sessionStorage.setItem('korgan_oauth_provider', 'github');
    sessionStorage.setItem('root_warning_dismissed', 'true');

    const reload = vi.fn();
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ status: 'ok', build_id: 'b2', auth_epoch: 1 }), {
          status: 200,
        }),
      ),
    );

    const reloaded = await checkAndSyncServerCache(reload);
    expect(reloaded).toBe(true);
    expect(reload).toHaveBeenCalledTimes(1);
    expect(localStorage.getItem('wadm_build_id')).toBe('b2');
    expect(localStorage.getItem('korgan_session_hint')).toBe('1');
    expect(localStorage.getItem('wadm:ui_layout:admin')).toBeNull();
    expect(localStorage.getItem('wadm_system_logs')).toBeNull();
    expect(sessionStorage.getItem('korgan_oauth_provider')).toBe('github');
    expect(sessionStorage.getItem('root_warning_dismissed')).toBeNull();
  });

  it('clears ALL caches including auth keys when auth_epoch changes', async () => {
    localStorage.setItem('wadm_build_id', 'b1');
    localStorage.setItem('wadm_auth_epoch', '1');
    localStorage.setItem('korgan_session_hint', '1');
    localStorage.setItem('wadm:ui_layout:admin', '{"sidebar_order":[]}');
    sessionStorage.setItem('korgan_oauth_provider', 'github');

    const reload = vi.fn();
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ status: 'ok', build_id: 'b1', auth_epoch: 2 }), {
          status: 200,
        }),
      ),
    );

    const reloaded = await checkAndSyncServerCache(reload);
    expect(reloaded).toBe(true);
    expect(reload).toHaveBeenCalledTimes(1);
    expect(localStorage.getItem('korgan_session_hint')).toBeNull();
    expect(localStorage.getItem('wadm:ui_layout:admin')).toBeNull();
    expect(sessionStorage.getItem('korgan_oauth_provider')).toBeNull();
    expect(localStorage.getItem('wadm_auth_epoch')).toBe('2');
  });
});
