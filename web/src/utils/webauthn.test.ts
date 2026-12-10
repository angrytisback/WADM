import { describe, expect, it } from 'vitest';
import { arrayBufferToBase64url, base64urlToArrayBuffer } from './webauthn';

function bytes(buf: ArrayBuffer): number[] {
  return Array.from(new Uint8Array(buf));
}

describe('base64url helpers', () => {
  it('encodes without padding and with the URL-safe alphabet', () => {
    // 0xfb 0xff 0xfe encodes to "+//+" in standard base64.
    const encoded = arrayBufferToBase64url(new Uint8Array([0xfb, 0xff, 0xfe]).buffer);
    expect(encoded).toBe('-__-');
    expect(encoded).not.toMatch(/[+/=]/);
  });

  it('drops padding for lengths that are not a multiple of three', () => {
    expect(arrayBufferToBase64url(new Uint8Array([1]).buffer)).toBe('AQ');
    expect(arrayBufferToBase64url(new Uint8Array([1, 2]).buffer)).toBe('AQI');
  });

  it('decodes URL-safe input with missing padding', () => {
    expect(bytes(base64urlToArrayBuffer('-__-'))).toEqual([0xfb, 0xff, 0xfe]);
    expect(bytes(base64urlToArrayBuffer('AQ'))).toEqual([1]);
    expect(bytes(base64urlToArrayBuffer('AQI'))).toEqual([1, 2]);
  });

  it('round-trips arbitrary byte values including the empty buffer', () => {
    const all = new Uint8Array(256).map((_, i) => i);
    expect(bytes(base64urlToArrayBuffer(arrayBufferToBase64url(all.buffer)))).toEqual(
      Array.from(all),
    );
    expect(base64urlToArrayBuffer('').byteLength).toBe(0);
    expect(arrayBufferToBase64url(new ArrayBuffer(0))).toBe('');
  });
});
