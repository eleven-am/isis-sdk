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
	ErrExpired                  = fmt.Errorf("%w: expired", ErrInvalidToken)
	ErrNotYetValid              = fmt.Errorf("%w: not yet valid", ErrInvalidToken)
	ErrAudience                 = fmt.Errorf("%w: wrong audience", ErrInvalidToken)
	ErrSenderConstrained        = fmt.Errorf("%w: sender-constrained tokens are not accepted by this resource", ErrInvalidToken)
	ErrSignature                = fmt.Errorf("%w: signature not verified", ErrInvalidToken)
	ErrStateMismatch            = errors.New("isis: state does not match the sign-in in progress")
	ErrNonceMismatch            = errors.New("isis: nonce does not match the sign-in in progress")
	ErrIssuerMismatch           = errors.New("isis: issuer mismatch")
	ErrKeysUnavailable          = errors.New("isis: issuer signing keys unavailable")
	ErrIntrospectionUnavailable = errors.New("isis: token introspection unavailable")
	ErrInvalidReturnTo          = errors.New("isis: return path must be a local absolute path")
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
