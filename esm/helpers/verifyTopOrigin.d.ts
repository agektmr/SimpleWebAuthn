/**
 * Check that a WebAuthn response that was generated cross-origin (e.g. within an iframe) came
 * from an expected top-level origin.
 *
 * Raises a `SimpleWebAuthnError` if the `crossOrigin` and `topOrigin` values in `clientDataJSON`
 * are unexpected values.
 */
export declare function verifyTopOrigin(opts: {
    crossOrigin?: boolean;
    topOrigin?: string;
    expectedTopOrigin?: string | string[];
}): void;
//# sourceMappingURL=verifyTopOrigin.d.ts.map