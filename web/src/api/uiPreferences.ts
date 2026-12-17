import { sanitizeLayout, type UiLayoutPreferences } from '../utils/layout';

const ENDPOINT = '/api/ui/preferences';

async function parse(res: Response): Promise<UiLayoutPreferences | null> {
  const body = (await res.json().catch(() => null)) as { layout?: unknown } | null;
  return body && body.layout ? sanitizeLayout(body.layout) : null;
}

/** Returns the saved layout, or `null` when the user never customized it. */
export async function fetchLayout(): Promise<UiLayoutPreferences | null> {
  const res = await fetch(ENDPOINT);
  if (!res.ok) throw new Error(`Failed to load layout (${res.status})`);
  return parse(res);
}

export async function saveLayout(layout: UiLayoutPreferences): Promise<void> {
  const res = await fetch(ENDPOINT, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(layout),
  });
  if (!res.ok) {
    const body = (await res.json().catch(() => null)) as { error?: string } | null;
    throw new Error(body?.error || `Failed to save layout (${res.status})`);
  }
}

export async function deleteLayout(): Promise<void> {
  const res = await fetch(ENDPOINT, { method: 'DELETE' });
  if (!res.ok) throw new Error(`Failed to reset layout (${res.status})`);
}
