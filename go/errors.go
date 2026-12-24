package isis

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrNoCredential             = errors.New("isis: no credential presented")
	ErrInvalidToken             = errors.New("isis: invalid token")
	ErrMalformed                = fmt.Errorf("%w: malformed", ErrInvalidToken)
	ErrWrongType                = fmt.Errorf("%w: wrong token type", ErrInvalidToken)
	ErrDisallowedAlgorithm      = fmt.Errorf("%w: signing algorithm not allowed", ErrMalformed)
	ErrExpired                  = fmt.Errorf("%w: expired", ErrInvalidToken)
	ErrNotYetValid              = fmt.Errorf("%w: not yet valid", ErrInvalidToken)
	ErrAudience                 = fmt.Errorf("%w: wrong audience", ErrInvalidToken)
	ErrSenderConstrained        = fmt.Errorf("%w: a sender-constrained token must be presented with the DPoP scheme and a proof", ErrInvalidToken)
	ErrDPoPProof                = fmt.Errorf("%w: invalid DPoP proof", ErrInvalidToken)
	ErrSignature                = fmt.Errorf("%w: signature not verified", ErrInvalidToken)
	ErrStaleAuthentication      = fmt.Errorf("%w: the authentication is older than the requested max age", ErrInvalidToken)
	ErrUnmetACR                 = fmt.Errorf("%w: the authentication does not meet the requested acr", ErrInvalidToken)
	ErrStateMismatch            = errors.New("isis: state does not match the sign-in in progress")
	ErrNonceMismatch            = errors.New("isis: nonce does not match the sign-in in progress")
	ErrIssuerMismatch           = errors.New("isis: issuer mismatch")
	ErrKeysUnavailable          = errors.New("isis: issuer signing keys unavailable")
	ErrIntrospectionUnavailable = errors.New("isis: token introspection unavailable")
	ErrNoEndSession             = errors.New("isis: the issuer does not advertise an end_session_endpoint")
	ErrInvalidReturnTo          = errors.New("isis: return path must be a local absolute path")
	ErrInvalidACRValues         = errors.New("isis: ACR values must be at most 256 bytes when joined")
	ErrReservedParameter        = errors.New("isis: the authorization parameter is empty or set by the SDK")
	ErrNoUserInfo               = errors.New("isis: the issuer does not advertise a userinfo_endpoint")
	ErrSubjectMismatch          = errors.New("isis: the subject is not the expected subject")
	ErrUntrustedSource          = errors.New("isis: the request did not come from a trusted proxy")
	ErrCrossOrigin              = errors.New("isis: a session request came from another origin")
	ErrReplayUnavailable        = errors.New("isis: replay protection unavailable")
	ErrTargetOutsideResource    = errors.New("isis: the request target is outside the resource")
)

var (
	errUnboundDPoP      = fmt.Errorf("%w: the DPoP scheme was used with a token that is not bound to a key", ErrInvalidToken)
	errBindingDisagrees = fmt.Errorf("%w: the token binding disagrees with the introspection result", ErrSenderConstrained)
)

var errTokenIssuer = fmt.Errorf("%w: %w", ErrInvalidToken, ErrIssuerMismatch)

type OAuthError struct {
	Code        string
	Description string
	Status      int
	MaxAge      time.Duration
	ACRValues   []string
}

func (failure *OAuthError) Error() string {
	var message strings.Builder
	message.WriteString("isis: ")
	message.WriteString(failure.Code)
	if failure.Description != "" {
		message.WriteString(": ")
		message.WriteString(failure.Description)
	}
	if failure.Status != 0 {
		fmt.Fprintf(&message, " (status %d)", failure.Status)
	}
	return message.String()
}

type ProofReason string

const (
	ProofMalformed           ProofReason = "malformed"
	ProofDisallowedAlgorithm ProofReason = "disallowed_alg"
	ProofWrongType           ProofReason = "wrong_typ"
	ProofBadKey              ProofReason = "invalid_jwk"
	ProofWeakKey             ProofReason = "weak_key"
	ProofBadSignature        ProofReason = "bad_signature"
	ProofMissingID           ProofReason = "missing_jti"
	ProofWrongMethod         ProofReason = "wrong_htm"
	ProofWrongURL            ProofReason = "wrong_htu"
	ProofNotFresh            ProofReason = "wrong_iat"
	ProofWrongToken          ProofReason = "wrong_ath"
	ProofWrongKey            ProofReason = "wrong_jkt"
	ProofReplayed            ProofReason = "replayed"
	ProofMissing             ProofReason = "missing_proof"
	ProofTooMany             ProofReason = "multiple_proofs"
)

type DPoPProofError struct {
	ProofReason ProofReason
	Detail      string
}

func (failure *DPoPProofError) Error() string {
	return fmt.Sprintf("%s: %s", ErrDPoPProof, failure.Detail)
}

func (failure *DPoPProofError) Unwrap() error { return ErrDPoPProof }
