import type {
  AuthenticationExtensionsClientOutputsJSONFuture,
  Uint8Array_,
} from '../types/index.ts';
import type { AuthenticationExtensionsAuthenticatorOutputs } from './decodeAuthenticatorExtensions.ts';
import { decodeCredentialPublicKey } from './decodeCredentialPublicKey.ts';
import { COSEKEYS, isCOSEAlg, isCOSEKty } from './cose.ts';
import { isoBase64URL, isoUint8Array } from './iso/index.ts';
import { verifySignature } from './verifySignature.ts';

/**
 * Verify the `cmtgKeys` WebAuthn extension output for both registration and authentication.
 *
 * Follows W3C WebAuthn Level 3 PR #2377 (`d61edde`) + PR #2487:
 * - Reads the `COSE_Key` public key from `authData.extensions.cmtgKeys[0]`
 * - Reads the signature from `clientExtensionResults.cmtgKeys[0].signature` (ignoring any extra keys)
 * - Verifies algorithm parity with `credentialPublicKey` and validates the signature over `authData || clientDataHash`
 *
 * Returns `[cmtgKeyBytes]` when present and valid, or `undefined` if `cmtgKeys` is absent from both outputs.
 */
export async function verifyCmtgKeys(opts: {
  authData: Uint8Array_;
  clientDataHash: Uint8Array_;
  authenticatorExtensionResults?: AuthenticationExtensionsAuthenticatorOutputs;
  clientExtensionResults?: AuthenticationExtensionsClientOutputsJSONFuture;
  credentialPublicKey: Uint8Array_;
}): Promise<Uint8Array_[] | undefined> {
  const {
    authData,
    clientDataHash,
    authenticatorExtensionResults,
    clientExtensionResults,
    credentialPublicKey,
  } = opts;

  const authExtObj = typeof authenticatorExtensionResults === 'object' &&
      authenticatorExtensionResults !== null &&
      !Array.isArray(authenticatorExtensionResults)
    ? (authenticatorExtensionResults as Record<string, unknown>)
    : undefined;

  const cmtgKeysAuthData = authExtObj?.cmtgKeys;
  const cmtgOutputsClient = clientExtensionResults?.cmtgKeys;

  const hasAuthDataCmtgKeys = cmtgKeysAuthData !== undefined;
  const hasClientCmtgKeys = cmtgOutputsClient !== undefined;

  if (!hasAuthDataCmtgKeys && !hasClientCmtgKeys) {
    return undefined;
  }

  if (!hasAuthDataCmtgKeys || !hasClientCmtgKeys) {
    throw new Error(
      'Both authData.extensions.cmtgKeys and clientExtensionResults.cmtgKeys must be present together',
    );
  }

  if (!Array.isArray(cmtgKeysAuthData) || cmtgKeysAuthData.length === 0) {
    throw new Error(
      'CMTG keys authenticator extension output must be a non-empty array of byte strings',
    );
  }

  for (const entry of cmtgKeysAuthData) {
    if (!(entry instanceof Uint8Array)) {
      throw new Error(
        'CMTG keys authenticator extension output must contain only byte strings',
      );
    }
  }

  if (cmtgKeysAuthData.length > 1) {
    throw new Error(
      'CMTG keys authenticator extension output must contain at most 1 key',
    );
  }

  const cmtgKeyBytes = Uint8Array.from(cmtgKeysAuthData[0]);

  let decodedCmtgKey: ReturnType<typeof decodeCredentialPublicKey>;
  try {
    decodedCmtgKey = decodeCredentialPublicKey(cmtgKeyBytes);
  } catch (err) {
    throw new Error('Failed to decode CMTG public key as COSE_Key', {
      cause: err as Error,
    });
  }

  if (!(decodedCmtgKey instanceof Map)) {
    throw new Error('Decoded CMTG public key was not a COSE_Key map');
  }

  const cmtgKty = decodedCmtgKey.get(COSEKEYS.kty);
  const cmtgAlg = decodedCmtgKey.get(COSEKEYS.alg);
  if (!isCOSEKty(cmtgKty) || !isCOSEAlg(cmtgAlg)) {
    throw new Error('CMTG COSE_Key was missing a valid kty or alg');
  }

  if (!Array.isArray(cmtgOutputsClient) || cmtgOutputsClient.length === 0) {
    throw new Error(
      'CMTG keys client extension output must be a non-empty array',
    );
  }

  if (cmtgOutputsClient.length > 1) {
    throw new Error(
      'CMTG keys client extension output must contain at most 1 entry',
    );
  }

  const extensionOutput = cmtgOutputsClient[0] as unknown;
  if (
    typeof extensionOutput !== 'object' ||
    extensionOutput === null ||
    Array.isArray(extensionOutput)
  ) {
    throw new Error('CMTG keys client extension output entry must be an object');
  }

  // Per spec, RPs MUST ignore any keys not defined in AuthenticationExtensionsCmtgKeysOutputs.
  const rawSignature = (extensionOutput as Record<string, unknown>).signature;
  if (
    typeof rawSignature !== 'string' ||
    rawSignature.length === 0 ||
    !isoBase64URL.isBase64URL(rawSignature)
  ) {
    throw new Error(
      'CMTG keys client extension output entry was missing a valid base64url signature',
    );
  }

  const decodedCredentialPublicKey = decodeCredentialPublicKey(credentialPublicKey);
  const credentialAlg = decodedCredentialPublicKey.get(COSEKEYS.alg);
  if (typeof credentialAlg !== 'number') {
    throw new Error('Credential public key was missing numeric alg');
  }

  if (cmtgAlg !== credentialAlg) {
    throw new Error(
      `CMTG public key algorithm (${cmtgAlg}) did not match credential public key algorithm (${credentialAlg})`,
    );
  }

  const signatureBytes = isoBase64URL.toBuffer(rawSignature);
  const signatureBase = isoUint8Array.concat([authData, clientDataHash]);

  let verified = false;
  try {
    verified = await verifySignature({
      signature: signatureBytes,
      data: signatureBase,
      credentialPublicKey: cmtgKeyBytes,
    });
  } catch (err) {
    throw new Error('CMTG key signature could not be verified', {
      cause: err as Error,
    });
  }

  if (!verified) {
    throw new Error('CMTG key signature could not be verified');
  }

  return [cmtgKeyBytes];
}
