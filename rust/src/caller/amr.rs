//! The RFC 8176 authentication method reference values isis puts in the `amr` claim of the verified token (isis puts it only in ID tokens).
//!
//! Use [`Caller::acr`](super::Caller::acr) for decisions; [`Caller::amr`](super::Caller::amr) is
//! informative and may carry values an app does not know, which it should ignore.

/// A password was verified.
pub const AMR_PASSWORD: &str = "pwd";

/// A one-time secret was verified: an authenticator, emailed or recovery code, or an invitation.
pub const AMR_ONE_TIME_PASSWORD: &str = "otp";

/// Possession of a key was proven, as a passkey does.
pub const AMR_PROOF_OF_POSSESSION: &str = "pop";

/// Two or more authentication factors were verified.
pub const AMR_MULTI_FACTOR: &str = "mfa";
