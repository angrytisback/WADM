import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  isStepUpRequired,
  KorganApiError,
  korganFetch,
  wadmKorganFetch,
} from './korgan';

type FetchMock = ReturnType<typeof vi.fn>;

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

function problem(status: number, code: string, detail: string): Response {
  return json({ type: 'about:blank', title: 'Problem', status, code, detail }, status);
}

let fetchMock: FetchMock;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function calledPaths(): string[] {
  return fetchMock.mock.calls.map((c) => String(c[0]));
}

describe('KorganApiError.fromResponse', () => {
  it('parses RFC 9457 problem details', async () => {
    const res = json(
      {
        title: 'Validation failed',
        status: 422,
        code: 'VALIDATION_ERROR',
        detail: 'bad input',
        errors: [{ field: 'email', reason: 'invalid' }],
      },
      422,
    );
    const err = await KorganApiError.fromResponse(res);
    expect(err.status).toBe(422);
    expect(err.code).toBe('VALIDATION_ERROR');
    expect(err.formatErrorMessage()).toBe('email: invalid');
  });

  it('parses the WADM admin error body shape', async () => {
    const err = await KorganApiError.fromResponse(json({ error: 'Admin role required' }, 403));
    expect(err.status).toBe(403);
    expect(err.detail).toBe('Admin role required');
    expect(err.code).toBe('INTERNAL_ERROR');
  });

  it('falls back to the raw text for non-JSON bodies', async () => {
    const err = await KorganApiError.fromResponse(
      new Response('upstream exploded', { status: 502, statusText: 'Bad Gateway' }),
    );
    expect(err.status).toBe(502);
    expect(err.detail).toBe('upstream exploded');
  });

  it('maps a bare 429 to RATE_LIMIT_EXCEEDED and reads Retry-After', async () => {
    const err = await KorganApiError.fromResponse(
      new Response('', { status: 429, headers: { 'Retry-After': '17' } }),
    );
    expect(err.code).toBe('RATE_LIMIT_EXCEEDED');
    expect(err.retryAfterSecs).toBe(17);
  });

  it('ignores a malformed or negative Retry-After', async () => {
    for (const value of ['soon', '-5']) {
      const err = await KorganApiError.fromResponse(
        new Response('', { status: 429, headers: { 'Retry-After': value } }),
      );
      expect(err.retryAfterSecs).toBeUndefined();
    }
  });
});

describe('step-up detection', () => {
  it('flags only 403 AUTH_FORBIDDEN errors that mention re-authentication', async () => {
    const stepUp = await KorganApiError.fromResponse(
      problem(403, 'AUTH_FORBIDDEN', 'Step-up authentication required'),
    );
    expect(isStepUpRequired(stepUp)).toBe(true);

    const plainForbidden = await KorganApiError.fromResponse(
      problem(403, 'AUTH_FORBIDDEN', 'Insufficient role'),
    );
    expect(isStepUpRequired(plainForbidden)).toBe(false);

    const wrongStatus = await KorganApiError.fromResponse(
      problem(401, 'AUTH_FORBIDDEN', 'step-up needed'),
    );
    expect(isStepUpRequired(wrongStatus)).toBe(false);

    expect(isStepUpRequired(new Error('step-up'))).toBe(false);
  });
});

describe('korganFetch request construction', () => {
  it('never sends Authorization and always uses cookie credentials', async () => {
    fetchMock.mockResolvedValueOnce(json({ ok: true }));
    await korganFetch('/api/v1/users/me', { headers: { Authorization: 'Bearer leaked' } });

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = new Headers(init.headers);
    expect(headers.has('Authorization')).toBe(false);
    expect(headers.get('Accept')).toBe('application/json');
    expect(headers.get('X-Client-Type')).toBe('web');
    expect(init.credentials).toBe('include');
  });

  it('sets a JSON content type only when there is a body', async () => {
    fetchMock.mockImplementation(async () => json({}));
    await korganFetch('/api/v1/a', { method: 'POST', body: { x: 1 } });
    await korganFetch('/api/v1/b', { headers: { 'Content-Type': 'text/plain' } });

    const withBody = new Headers((fetchMock.mock.calls[0][1] as RequestInit).headers);
    const withoutBody = new Headers((fetchMock.mock.calls[1][1] as RequestInit).headers);
    expect(withBody.get('Content-Type')).toBe('application/json');
    expect((fetchMock.mock.calls[0][1] as RequestInit).body).toBe('{"x":1}');
    expect(withoutBody.has('Content-Type')).toBe(false);
  });

  it('returns undefined for empty responses', async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await expect(korganFetch('/api/v1/auth/logout', { method: 'POST' })).resolves.toBeUndefined();
  });

  it('wraps network failures as NETWORK_ERROR with status 0', async () => {
    fetchMock.mockRejectedValueOnce(new TypeError('offline'));
    const err = await korganFetch('/api/v1/users/me').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KorganApiError);
    expect((err as KorganApiError).status).toBe(0);
    expect((err as KorganApiError).code).toBe('NETWORK_ERROR');
  });
});

describe('korganFetch session refresh', () => {
  it('refreshes once on an expired token and retries the original request', async () => {
    fetchMock
      .mockResolvedValueOnce(problem(401, 'AUTH_TOKEN_EXPIRED', 'expired'))
      .mockResolvedValueOnce(new Response(null, { status: 200 })) // refresh
      .mockResolvedValueOnce(json({ id: 'u1' }));

    await expect(korganFetch<{ id: string }>('/api/v1/users/me')).resolves.toEqual({ id: 'u1' });
    expect(calledPaths()).toEqual([
      '/api/v1/users/me',
      '/api/v1/auth/refresh',
      '/api/v1/users/me',
    ]);
  });

  it('surfaces the original 401 when the refresh itself fails', async () => {
    fetchMock
      .mockResolvedValueOnce(problem(401, 'AUTH_UNAUTHENTICATED', 'no session'))
      .mockResolvedValueOnce(new Response(null, { status: 401 })); // refresh rejected

    const err = await korganFetch('/api/v1/users/me').catch((e: unknown) => e);
    expect((err as KorganApiError).status).toBe(401);
    expect((err as KorganApiError).code).toBe('AUTH_UNAUTHENTICATED');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('does not loop: a failing retry is reported without a second refresh', async () => {
    fetchMock
      .mockResolvedValueOnce(problem(401, 'AUTH_TOKEN_EXPIRED', 'expired'))
      .mockResolvedValueOnce(new Response(null, { status: 200 })) // refresh
      .mockResolvedValueOnce(problem(401, 'AUTH_TOKEN_EXPIRED', 'still expired'));

    const err = await korganFetch('/api/v1/users/me').catch((e: unknown) => e);
    expect((err as KorganApiError).detail).toBe('still expired');
    expect(calledPaths().filter((p) => p === '/api/v1/auth/refresh')).toHaveLength(1);
  });

  it('does not refresh for excluded paths, skipRefresh or non-refreshable codes', async () => {
    fetchMock.mockImplementation(async () => problem(401, 'AUTH_TOKEN_EXPIRED', 'expired'));
    await korganFetch('/api/v1/auth/login', { method: 'POST', body: {} }).catch(() => undefined);
    await korganFetch('/api/v1/users/me', { skipRefresh: true }).catch(() => undefined);
    expect(calledPaths()).toEqual(['/api/v1/auth/login', '/api/v1/users/me']);

    fetchMock.mockReset();
    fetchMock.mockImplementation(async () => problem(401, 'AUTH_INVALID_CREDENTIALS', 'wrong password'));
    await korganFetch('/api/v1/users/me').catch(() => undefined);
    expect(calledPaths()).toEqual(['/api/v1/users/me']);
  });

  it('does not refresh on non-401 failures such as 403', async () => {
    fetchMock.mockImplementation(async () => problem(403, 'AUTH_FORBIDDEN', 'nope'));
    await korganFetch('/api/v1/users/me').catch(() => undefined);
    expect(calledPaths()).toEqual(['/api/v1/users/me']);
  });

  it('shares a single refresh between concurrent expired requests', async () => {
    let refreshCalls = 0;
    fetchMock.mockImplementation(async (input: RequestInfo | URL) => {
      const path = String(input);
      if (path === '/api/v1/auth/refresh') {
        refreshCalls += 1;
        await new Promise((r) => setTimeout(r, 10));
        return new Response(null, { status: 200 });
      }
      const seen = fetchMock.mock.calls.filter((c) => String(c[0]) === path).length;
      return seen === 1 ? problem(401, 'AUTH_TOKEN_EXPIRED', 'expired') : json({ path });
    });

    const [a, b] = await Promise.all([
      korganFetch<{ path: string }>('/api/v1/a'),
      korganFetch<{ path: string }>('/api/v1/b'),
    ]);
    expect(a.path).toBe('/api/v1/a');
    expect(b.path).toBe('/api/v1/b');
    expect(refreshCalls).toBe(1);
  });
});

describe('wadmKorganFetch', () => {
  it('maps admin API errors and never attempts a refresh', async () => {
    fetchMock.mockResolvedValueOnce(json({ error: 'Unauthorized' }, 401));
    const err = await wadmKorganFetch('/api/korgan/users').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KorganApiError);
    expect((err as KorganApiError).status).toBe(401);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});
