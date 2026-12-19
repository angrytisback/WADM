import { describe, expect, it } from 'vitest';
import { isValidPluginId, pluginApiPath } from './pluginId';

describe('isValidPluginId', () => {
  it('accepts manifest-style ids', () => {
    for (const id of ['wadm-nginx-manager', 'test-pkg', 'plugin_1', 'a.b-c']) {
      expect(isValidPluginId(id)).toBe(true);
    }
  });

  it('rejects ids that could redirect the API request', () => {
    for (const id of [
      '',
      '..',
      '../system/reboot',
      'x/../../users',
      'a?b=1',
      'a#b',
      '%2e%2e',
      '.hidden',
      'a b',
      'a'.repeat(129),
    ]) {
      expect(isValidPluginId(id)).toBe(false);
    }
  });
});

describe('pluginApiPath', () => {
  it('encodes the id as one path segment', () => {
    expect(pluginApiPath('wadm-nginx-manager')).toBe('/api/plugins/wadm-nginx-manager');
    expect(pluginApiPath('../x')).toBe('/api/plugins/..%2Fx');
  });
});
