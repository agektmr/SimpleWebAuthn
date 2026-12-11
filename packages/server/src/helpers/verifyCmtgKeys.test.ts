import { assertEquals, assertRejects } from '@std/assert';

import { verifyCmtgKeys } from './verifyCmtgKeys.ts';
import { parseAuthenticatorData } from './parseAuthenticatorData.ts';
import { COSEALG, COSECRV, COSEKEYS, COSEKTY } from './cose.ts';
import { isoBase64URL, isoCBOR, isoUint8Array } from './iso/index.ts';
import type { Uint8Array_ } from '../types/index.ts';

function encodeDerInteger(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) {
    start++;
  }
  const trimmed = bytes.slice(start);
  const needsLeadingZero = (trimmed[0] & 0x80) !== 0;
  const result = new Uint8Array(trimmed.length + (needsLeadingZero ? 1 : 0));
  if (needsLeadingZero) {
    result[0] = 0x00;
    result.set(trimmed, 1);
  } else {
    result.set(trimmed, 0);
  }
  return result;
}

function p1363ToDer(signature: ArrayBuffer): Uint8Array_ {
  const bytes = new Uint8Array(signature);
  const half = bytes.length / 2;
  const r = encodeDerInteger(bytes.slice(0, half));
  const s = encodeDerInteger(bytes.slice(half));

  const seqLen = 2 + r.length + 2 + s.length;
  const headerLen = seqLen >= 128 ? 3 : 2;
  const der = new Uint8Array(headerLen + seqLen);
  let offset = 0;
  der[offset++] = 0x30;
  if (seqLen >= 128) {
    der[offset++] = 0x81;
  }
  der[offset++] = seqLen;
  der[offset++] = 0x02;
  der[offset++] = r.length;
  der.set(r, offset);
  offset += r.length;
  der[offset++] = 0x02;
  der[offset++] = s.length;
  der.set(s, offset);
  return der as Uint8Array_;
}

async function generateEC2TestKey(alg: COSEALG.ES256 | COSEALG.ES384): Promise<{
  privateKey: CryptoKey;
  coseKeyBytes: Uint8Array_;
  hashName: 'SHA-256' | 'SHA-384';
}> {
  const namedCurve = alg === COSEALG.ES256 ? 'P-256' : 'P-384';
  const crv = alg === COSEALG.ES256 ? COSECRV.P256 : COSECRV.P384;
  const hashName = alg === COSEALG.ES256 ? 'SHA-256' : 'SHA-384';

  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve },
    true,
    ['sign', 'verify'],
  );
  const jwk = await crypto.subtle.exportKey('jwk', keyPair.publicKey);
  const coseMap = new Map<number, number | Uint8Array>();
  coseMap.set(COSEKEYS.kty, COSEKTY.EC2);
  coseMap.set(COSEKEYS.alg, alg);
  coseMap.set(COSEKEYS.crv, crv);
  coseMap.set(COSEKEYS.x, isoBase64URL.toBuffer(jwk.x!));
  coseMap.set(COSEKEYS.y, isoBase64URL.toBuffer(jwk.y!));

  return {
    privateKey: keyPair.privateKey,
    coseKeyBytes: Uint8Array.from(isoCBOR.encode(coseMap)) as Uint8Array_,
    hashName,
  };
}

async function signCmtgPayload(
  privateKey: CryptoKey,
  hashName: 'SHA-256' | 'SHA-384',
  authData: Uint8Array_,
  clientDataHash: Uint8Array_,
): Promise<string> {
  const data = isoUint8Array.concat([authData, clientDataHash]);
  const rawSig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: hashName },
    privateKey,
    data,
  );
  return isoBase64URL.fromBuffer(p1363ToDer(rawSig));
}

function buildAuthDataWithCmtgKeys(cmtgKeys: unknown): Uint8Array_ {
  const rpIdHash = new Uint8Array(32).fill(0xaa);
  // UP + BE + BS + ED
  const flags = new Uint8Array([0x01 | 0x08 | 0x10 | 0x80]);
  const counter = new Uint8Array([0, 0, 0, 1]);
  const extMap = new Map<string, unknown>();
  extMap.set('cmtgKeys', cmtgKeys);
  const extBytes = Uint8Array.from(isoCBOR.encode(extMap as unknown as Map<string, Uint8Array>));
  return isoUint8Array.concat([rpIdHash, flags, counter, extBytes]);
}

Deno.test('verifyCmtgKeys returns undefined when absent from both authData and clientExtensionResults', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);
  const result = await verifyCmtgKeys({
    authData: new Uint8Array(37) as Uint8Array_,
    clientDataHash: new Uint8Array(32) as Uint8Array_,
    authenticatorExtensionResults: {},
    clientExtensionResults: {},
    credentialPublicKey: credKey.coseKeyBytes,
  });

  assertEquals(result, undefined);
});

Deno.test('verifyCmtgKeys verifies valid ES256 CMTG key and signature (including parseAuthenticatorData round-trip)', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);
  const cmtgKey = await generateEC2TestKey(COSEALG.ES256);
  const authData = buildAuthDataWithCmtgKeys([cmtgKey.coseKeyBytes]);
  const parsed = parseAuthenticatorData(authData);
  const clientDataHash = new Uint8Array(32).fill(0x42) as Uint8Array_;
  const signature = await signCmtgPayload(
    cmtgKey.privateKey,
    cmtgKey.hashName,
    authData,
    clientDataHash,
  );

  const result = await verifyCmtgKeys({
    authData,
    clientDataHash,
    authenticatorExtensionResults: parsed.extensionsData,
    clientExtensionResults: {
      cmtgKeys: [{ signature }],
    },
    credentialPublicKey: credKey.coseKeyBytes,
  });

  assertEquals(result, [cmtgKey.coseKeyBytes]);
});

Deno.test('verifyCmtgKeys verifies valid ES384 CMTG key and signature', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES384);
  const cmtgKey = await generateEC2TestKey(COSEALG.ES384);
  const authData = buildAuthDataWithCmtgKeys([cmtgKey.coseKeyBytes]);
  const parsed = parseAuthenticatorData(authData);
  const clientDataHash = new Uint8Array(32).fill(0x55) as Uint8Array_;
  const signature = await signCmtgPayload(
    cmtgKey.privateKey,
    cmtgKey.hashName,
    authData,
    clientDataHash,
  );

  const result = await verifyCmtgKeys({
    authData,
    clientDataHash,
    authenticatorExtensionResults: parsed.extensionsData,
    clientExtensionResults: {
      cmtgKeys: [{ signature }],
    },
    credentialPublicKey: credKey.coseKeyBytes,
  });

  assertEquals(result, [cmtgKey.coseKeyBytes]);
});

Deno.test('verifyCmtgKeys ignores extra keys in clientExtensionResults.cmtgKeys[0]', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);
  const cmtgKey = await generateEC2TestKey(COSEALG.ES256);
  const authData = buildAuthDataWithCmtgKeys([cmtgKey.coseKeyBytes]);
  const parsed = parseAuthenticatorData(authData);
  const clientDataHash = new Uint8Array(32).fill(0x11) as Uint8Array_;
  const signature = await signCmtgPayload(
    cmtgKey.privateKey,
    cmtgKey.hashName,
    authData,
    clientDataHash,
  );

  const result = await verifyCmtgKeys({
    authData,
    clientDataHash,
    authenticatorExtensionResults: parsed.extensionsData,
    clientExtensionResults: {
      cmtgKeys: [
        {
          signature,
          cmtgKey: 'ignored-transitional-value',
        } as unknown as { signature: string },
      ],
    },
    credentialPublicKey: credKey.coseKeyBytes,
  });

  assertEquals(result, [cmtgKey.coseKeyBytes]);
});

Deno.test('verifyCmtgKeys rejects when only authData.extensions.cmtgKeys is present', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);
  const cmtgKey = await generateEC2TestKey(COSEALG.ES256);
  const authData = buildAuthDataWithCmtgKeys([cmtgKey.coseKeyBytes]);

  await assertRejects(
    () =>
      verifyCmtgKeys({
        authData,
        clientDataHash: new Uint8Array(32) as Uint8Array_,
        authenticatorExtensionResults: { cmtgKeys: [cmtgKey.coseKeyBytes] },
        clientExtensionResults: {},
        credentialPublicKey: credKey.coseKeyBytes,
      }),
    Error,
    'must be present together',
  );
});

Deno.test('verifyCmtgKeys rejects when only clientExtensionResults.cmtgKeys is present', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);

  await assertRejects(
    () =>
      verifyCmtgKeys({
        authData: new Uint8Array(37) as Uint8Array_,
        clientDataHash: new Uint8Array(32) as Uint8Array_,
        authenticatorExtensionResults: {},
        clientExtensionResults: { cmtgKeys: [{ signature: 'AAAA' }] },
        credentialPublicKey: credKey.coseKeyBytes,
      }),
    Error,
    'must be present together',
  );
});

Deno.test('verifyCmtgKeys rejects empty authData cmtgKeys array', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);

  await assertRejects(
    () =>
      verifyCmtgKeys({
        authData: new Uint8Array(37) as Uint8Array_,
        clientDataHash: new Uint8Array(32) as Uint8Array_,
        authenticatorExtensionResults: { cmtgKeys: [] },
        clientExtensionResults: { cmtgKeys: [{ signature: 'AAAA' }] },
        credentialPublicKey: credKey.coseKeyBytes,
      }),
    Error,
    'non-empty array',
  );
});

Deno.test('verifyCmtgKeys rejects non-Uint8Array elements in authData cmtgKeys', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);

  await assertRejects(
    () =>
      verifyCmtgKeys({
        authData: new Uint8Array(37) as Uint8Array_,
        clientDataHash: new Uint8Array(32) as Uint8Array_,
        authenticatorExtensionResults: { cmtgKeys: ['not-bytes'] },
        clientExtensionResults: { cmtgKeys: [{ signature: 'AAAA' }] },
        credentialPublicKey: credKey.coseKeyBytes,
      }),
    Error,
    'only byte strings',
  );
});

Deno.test('verifyCmtgKeys rejects authData cmtgKeys with more than 1 entry', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);
  const cmtgKey = await generateEC2TestKey(COSEALG.ES256);

  await assertRejects(
    () =>
      verifyCmtgKeys({
        authData: new Uint8Array(37) as Uint8Array_,
        clientDataHash: new Uint8Array(32) as Uint8Array_,
        authenticatorExtensionResults: {
          cmtgKeys: [cmtgKey.coseKeyBytes, cmtgKey.coseKeyBytes],
        },
        clientExtensionResults: { cmtgKeys: [{ signature: 'AAAA' }] },
        credentialPublicKey: credKey.coseKeyBytes,
      }),
    Error,
    'at most 1 key',
  );
});

Deno.test('verifyCmtgKeys rejects malformed COSE_Key bytes', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);

  await assertRejects(
    () =>
      verifyCmtgKeys({
        authData: new Uint8Array(37) as Uint8Array_,
        clientDataHash: new Uint8Array(32) as Uint8Array_,
        authenticatorExtensionResults: {
          cmtgKeys: [new Uint8Array([0xff, 0xff])],
        },
        clientExtensionResults: { cmtgKeys: [{ signature: 'AAAA' }] },
        credentialPublicKey: credKey.coseKeyBytes,
      }),
    Error,
    'COSE_Key',
  );
});

Deno.test('verifyCmtgKeys rejects empty clientExtensionResults.cmtgKeys array', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);
  const cmtgKey = await generateEC2TestKey(COSEALG.ES256);

  await assertRejects(
    () =>
      verifyCmtgKeys({
        authData: new Uint8Array(37) as Uint8Array_,
        clientDataHash: new Uint8Array(32) as Uint8Array_,
        authenticatorExtensionResults: { cmtgKeys: [cmtgKey.coseKeyBytes] },
        clientExtensionResults: { cmtgKeys: [] },
        credentialPublicKey: credKey.coseKeyBytes,
      }),
    Error,
    'non-empty array',
  );
});

Deno.test('verifyCmtgKeys rejects clientExtensionResults.cmtgKeys with more than 1 entry', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);
  const cmtgKey = await generateEC2TestKey(COSEALG.ES256);

  await assertRejects(
    () =>
      verifyCmtgKeys({
        authData: new Uint8Array(37) as Uint8Array_,
        clientDataHash: new Uint8Array(32) as Uint8Array_,
        authenticatorExtensionResults: { cmtgKeys: [cmtgKey.coseKeyBytes] },
        clientExtensionResults: {
          cmtgKeys: [{ signature: 'AAAA' }, { signature: 'BBBB' }],
        },
        credentialPublicKey: credKey.coseKeyBytes,
      }),
    Error,
    'at most 1 entry',
  );
});

Deno.test('verifyCmtgKeys rejects missing signature in clientExtensionResults.cmtgKeys[0]', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);
  const cmtgKey = await generateEC2TestKey(COSEALG.ES256);

  await assertRejects(
    () =>
      verifyCmtgKeys({
        authData: new Uint8Array(37) as Uint8Array_,
        clientDataHash: new Uint8Array(32) as Uint8Array_,
        authenticatorExtensionResults: { cmtgKeys: [cmtgKey.coseKeyBytes] },
        clientExtensionResults: {
          cmtgKeys: [{} as unknown as { signature: string }],
        },
        credentialPublicKey: credKey.coseKeyBytes,
      }),
    Error,
    'missing a valid base64url signature',
  );
});

Deno.test('verifyCmtgKeys rejects algorithm mismatch between credential and CMTG key', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);
  const cmtgKey = await generateEC2TestKey(COSEALG.ES384);
  const authData = buildAuthDataWithCmtgKeys([cmtgKey.coseKeyBytes]);
  const clientDataHash = new Uint8Array(32).fill(0x33) as Uint8Array_;
  const signature = await signCmtgPayload(
    cmtgKey.privateKey,
    cmtgKey.hashName,
    authData,
    clientDataHash,
  );

  await assertRejects(
    () =>
      verifyCmtgKeys({
        authData,
        clientDataHash,
        authenticatorExtensionResults: { cmtgKeys: [cmtgKey.coseKeyBytes] },
        clientExtensionResults: { cmtgKeys: [{ signature }] },
        credentialPublicKey: credKey.coseKeyBytes,
      }),
    Error,
    'did not match credential public key algorithm',
  );
});

Deno.test('verifyCmtgKeys rejects invalid or tampered CMTG signature', async () => {
  const credKey = await generateEC2TestKey(COSEALG.ES256);
  const cmtgKey = await generateEC2TestKey(COSEALG.ES256);
  const authData = buildAuthDataWithCmtgKeys([cmtgKey.coseKeyBytes]);
  const clientDataHash = new Uint8Array(32).fill(0x77) as Uint8Array_;
  // Sign wrong clientDataHash so signature is valid DER but fails verification
  const wrongHash = new Uint8Array(32).fill(0x88) as Uint8Array_;
  const badSignature = await signCmtgPayload(
    cmtgKey.privateKey,
    cmtgKey.hashName,
    authData,
    wrongHash,
  );

  await assertRejects(
    () =>
      verifyCmtgKeys({
        authData,
        clientDataHash,
        authenticatorExtensionResults: { cmtgKeys: [cmtgKey.coseKeyBytes] },
        clientExtensionResults: { cmtgKeys: [{ signature: badSignature }] },
        credentialPublicKey: credKey.coseKeyBytes,
      }),
    Error,
    'CMTG key signature could not be verified',
  );
});
