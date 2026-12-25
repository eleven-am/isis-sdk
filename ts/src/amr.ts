/**
 * The RFC 8176 authentication method reference values isis puts in the `amr` claim of an ID token.
 * Use `caller.acr` for decisions; `caller.amr` is informative and may carry values an app does not
 * know, which it should ignore.
 */

/** A password was verified. */
export const AMR_PASSWORD = 'pwd';

/** A one-time secret was verified: an authenticator, emailed or recovery code, or an invitation. */
export const AMR_ONE_TIME_PASSWORD = 'otp';

/** Possession of a key was proven, as a passkey does. */
export const AMR_PROOF_OF_POSSESSION = 'pop';

/** Two or more authentication factors were verified. */
export const AMR_MULTI_FACTOR = 'mfa';
