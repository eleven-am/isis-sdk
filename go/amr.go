package isis

// The RFC 8176 authentication method reference values isis puts in the amr claim of an ID token.
// An app that wants a decision should read Caller.ACR; AMR is informative and may carry values an
// app does not know, which it should ignore.
const (
	// AMRPassword means a password was verified.
	AMRPassword = "pwd"
	// AMROneTimePassword means a one-time secret was verified: an authenticator code, an emailed
	// code, a recovery code or an invitation.
	AMROneTimePassword = "otp"
	// AMRProofOfPossession means possession of a key was proven, as a passkey does.
	AMRProofOfPossession = "pop"
	// AMRMultiFactor means two or more authentication factors were verified.
	AMRMultiFactor = "mfa"
)
