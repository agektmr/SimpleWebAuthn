import { assertEquals, assertThrows } from '@std/assert';

import { serializeClientExtensionResults } from './serializeClientExtensionResults.ts';
import type { AuthenticationExtensionsClientOutputsFuture } from '../types/index.ts';

Deno.test('serializeClientExtensionResults returns empty object for missing input', () => {
  assertEquals(serializeClientExtensionResults(undefined), {});
});

Deno.test('serializeClientExtensionResults preserves non-cmtgKeys extensions', () => {
  const input: AuthenticationExtensionsClientOutputsFuture = {
    appid: true,
    credProps: { rk: true },
  };
  assertEquals(serializeClientExtensionResults(input), {
    appid: true,
    credProps: { rk: true },
  });
});

Deno.test('serializeClientExtensionResults base64url-encodes ArrayBuffer signatures and drops extra keys', () => {
  const sigBytes = new Uint8Array([1, 2, 3, 4]);
  const extraBytes = new Uint8Array([9, 9, 9]);
  const input = {
    credProps: { rk: true },
    cmtgKeys: [
      {
        signature: sigBytes.buffer,
        cmtgKey: extraBytes.buffer,
      },
    ],
  } as unknown as AuthenticationExtensionsClientOutputsFuture;

  assertEquals(serializeClientExtensionResults(input), {
    credProps: { rk: true },
    cmtgKeys: [{ signature: 'AQIDBA' }],
  });
});

Deno.test('serializeClientExtensionResults supports ArrayBufferView signatures with non-zero byteOffset', () => {
  const backing = new Uint8Array([0xff, 5, 6, 7, 8, 0xff]);
  const view = backing.subarray(1, 5);
  const input = {
    cmtgKeys: [{ signature: view }],
  } as unknown as AuthenticationExtensionsClientOutputsFuture;

  assertEquals(serializeClientExtensionResults(input), {
    cmtgKeys: [{ signature: 'BQYHCA' }],
  });
});

Deno.test('serializeClientExtensionResults throws on invalid cmtgKeys entry without signature', () => {
  const input = {
    cmtgKeys: [{}],
  } as unknown as AuthenticationExtensionsClientOutputsFuture;

  assertThrows(
    () => serializeClientExtensionResults(input),
    Error,
    'Invalid cmtgKeys client extension output signature',
  );
});
