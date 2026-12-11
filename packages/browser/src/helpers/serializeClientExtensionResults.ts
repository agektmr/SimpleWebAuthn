import type {
  AuthenticationExtensionsClientOutputsFuture,
  AuthenticationExtensionsClientOutputsJSONFuture,
  AuthenticationExtensionsCmtgKeysOutputsJSON,
} from '../types/index.ts';
import { bufferToBase64URLString } from './bufferToBase64URLString.ts';

function toArrayBuffer(value: ArrayBuffer | ArrayBufferView): ArrayBuffer {
  if (value instanceof ArrayBuffer) {
    return value;
  }
  return value.buffer.slice(
    value.byteOffset,
    value.byteOffset + value.byteLength,
  ) as ArrayBuffer;
}

/**
 * Convert `PublicKeyCredential.getClientExtensionResults()` output into a JSON-serializable object.
 *
 * Preserves all other extension outputs verbatim, and converts `cmtgKeys` entries so each item's
 * `signature` (`ArrayBuffer` or `ArrayBufferView`) becomes a `Base64URLString` while dropping any
 * extra properties not in `AuthenticationExtensionsCmtgKeysOutputsJSON`.
 */
export function serializeClientExtensionResults(
  extensionResults?: AuthenticationExtensionsClientOutputsFuture,
): AuthenticationExtensionsClientOutputsJSONFuture {
  if (!extensionResults || typeof extensionResults !== 'object') {
    return {};
  }

  const { cmtgKeys, ...rest } = extensionResults;
  const serialized: AuthenticationExtensionsClientOutputsJSONFuture = { ...rest };

  if (Array.isArray(cmtgKeys)) {
    serialized.cmtgKeys = cmtgKeys.map((entry): AuthenticationExtensionsCmtgKeysOutputsJSON => {
      const signature = (entry as { signature?: ArrayBuffer | ArrayBufferView | string })
        ?.signature;
      if (signature instanceof ArrayBuffer || ArrayBuffer.isView(signature)) {
        return { signature: bufferToBase64URLString(toArrayBuffer(signature)) };
      }
      if (typeof signature === 'string') {
        return { signature };
      }
      throw new Error('Invalid cmtgKeys client extension output signature');
    });
  }

  return serialized;
}
