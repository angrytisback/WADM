/**
 * Plugin ids come from the URL hash (`#/plugin-<id>`), so they are attacker-controllable
 * through a crafted link. Only plain manifest-style ids are accepted: no `/`, `?`, `#`,
 * `%` or leading `.`, which keeps `/api/plugins/<id>/...` from resolving to another endpoint.
 */
const PLUGIN_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export function isValidPluginId(id: string): boolean {
  return PLUGIN_ID_PATTERN.test(id);
}

/** Base API path for one plugin, with the id percent-encoded as a single path segment. */
export function pluginApiPath(id: string): string {
  return `/api/plugins/${encodeURIComponent(id)}`;
}
