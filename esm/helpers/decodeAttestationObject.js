import { isoCBOR } from './iso/index.js';
import { SimpleWebAuthnError } from '../errors/index.js';
/**
 * Convert an AttestationObject buffer to a proper object
 *
 * @param base64AttestationObject Attestation Object buffer
 */
export function decodeAttestationObject(attestationObject) {
    const toReturn = _decodeAttestationObjectInternals.stubThis(isoCBOR.decodeFirst(attestationObject));
    if (!(toReturn instanceof Map)) {
        throw new SimpleWebAuthnError({
            message: 'attestationObject was not a CBOR map',
            code: 'INVALID_ATTESTATION_OBJECT',
        });
    }
    return toReturn;
}
/**
 * Make it possible to stub the return value during testing
 * @ignore Don't include this in docs output
 */
export const _decodeAttestationObjectInternals = {
    stubThis: (value) => value,
};
