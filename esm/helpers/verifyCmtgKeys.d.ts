import type { AuthenticationExtensionsClientOutputsJSONFuture, Uint8Array_ } from '../types/index.js';
import type { AuthenticationExtensionsAuthenticatorOutputs } from './decodeAuthenticatorExtensions.js';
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
export declare function verifyCmtgKeys(opts: {
    authData: Uint8Array_;
    clientDataHash: Uint8Array_;
    authenticatorExtensionResults?: AuthenticationExtensionsAuthenticatorOutputs;
    clientExtensionResults?: AuthenticationExtensionsClientOutputsJSONFuture;
    credentialPublicKey: Uint8Array_;
}): Promise<Uint8Array_[] | undefined>;
//# sourceMappingURL=verifyCmtgKeys.d.ts.map