"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports._decodeAttestationObjectInternals = void 0;
exports.decodeAttestationObject = decodeAttestationObject;
const index_js_1 = require("./iso/index.js");
const index_js_2 = require("../errors/index.js");
/**
 * Convert an AttestationObject buffer to a proper object
 *
 * @param base64AttestationObject Attestation Object buffer
 */
function decodeAttestationObject(attestationObject) {
    const toReturn = exports._decodeAttestationObjectInternals.stubThis(index_js_1.isoCBOR.decodeFirst(attestationObject));
    if (!(toReturn instanceof Map)) {
        throw new index_js_2.SimpleWebAuthnError({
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
exports._decodeAttestationObjectInternals = {
    stubThis: (value) => value,
};
