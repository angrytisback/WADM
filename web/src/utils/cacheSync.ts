const BUILD_ID_KEY = 'wadm_build_id';
const AUTH_EPOCH_KEY = 'wadm_auth_epoch';

const PRESERVED_LOCAL_KEYS = new Set([
  'korgan_session_hint',
  'korgan_pending_deletion',
  'wadm_stats_interval',
]);

const PRESERVED_SESSION_KEYS = new Set([
  'korgan_oauth_provider',
]);

interface HealthVersionPayload {
  status?: string;
  build_id?: string;
  auth_epoch?: number;
}

/**
 * Clears browser caches.
 * - `preserveAuth = true`: normal server/UI update — clears CacheStorage and UI/layout caches while preserving user session/auth keys.
 * - `preserveAuth = false`: Korgan / User Management update — clears everything in localStorage, sessionStorage, and CacheStorage.
 */
export async function clearClientCaches(preserveAuth: boolean): Promise<void> {
  try {
    if (typeof caches !== 'undefined' && typeof caches.keys === 'function') {
      const names = await caches.keys();
      await Promise.all(names.map((name) => caches.delete(name)));
    }
  } catch {
    // Ignore CacheStorage errors in restricted environments
  }

  try {
    if (preserveAuth) {
      for (const key of Object.keys(localStorage)) {
        if (!PRESERVED_LOCAL_KEYS.has(key) && key !== BUILD_ID_KEY && key !== AUTH_EPOCH_KEY) {
          localStorage.removeItem(key);
        }
      }
      for (const key of Object.keys(sessionStorage)) {
        if (!PRESERVED_SESSION_KEYS.has(key)) {
          sessionStorage.removeItem(key);
        }
      }
    } else {
      localStorage.clear();
      sessionStorage.clear();
    }
  } catch {
    // Ignore storage errors
  }
}

/**
 * Checks `/api/health` for server build or auth-epoch changes.
 * Returns `true` if caches were cleared and a reload was triggered.
 */
export async function checkAndSyncServerCache(
  reloadFn: () => void = () => window.location.reload(),
): Promise<boolean> {
  try {
    const res = await fetch('/api/health', { cache: 'no-store' });
    if (!res.ok) return false;
    const data = (await res.json()) as HealthVersionPayload;
    const nextBuildId = typeof data.build_id === 'string' ? data.build_id : '';
    const nextAuthEpoch =
      typeof data.auth_epoch === 'number' ? String(data.auth_epoch) : '';

    if (!nextBuildId && !nextAuthEpoch) return false;

    const prevBuildId = localStorage.getItem(BUILD_ID_KEY);
    const prevAuthEpoch = localStorage.getItem(AUTH_EPOCH_KEY);

    // First time seeing version metadata on this browser: store baseline without reloading.
    if (prevBuildId === null && prevAuthEpoch === null) {
      if (nextBuildId) localStorage.setItem(BUILD_ID_KEY, nextBuildId);
      if (nextAuthEpoch) localStorage.setItem(AUTH_EPOCH_KEY, nextAuthEpoch);
      return false;
    }

    const authChanged = Boolean(nextAuthEpoch && prevAuthEpoch && nextAuthEpoch !== prevAuthEpoch);
    const buildChanged = Boolean(nextBuildId && prevBuildId && nextBuildId !== prevBuildId);

    if (authChanged) {
      await clearClientCaches(false);
      if (nextBuildId) localStorage.setItem(BUILD_ID_KEY, nextBuildId);
      if (nextAuthEpoch) localStorage.setItem(AUTH_EPOCH_KEY, nextAuthEpoch);
      reloadFn();
      return true;
    }

    if (buildChanged) {
      await clearClientCaches(true);
      if (nextBuildId) localStorage.setItem(BUILD_ID_KEY, nextBuildId);
      if (nextAuthEpoch) localStorage.setItem(AUTH_EPOCH_KEY, nextAuthEpoch);
      reloadFn();
      return true;
    }

    return false;
  } catch {
    return false;
  }
}
