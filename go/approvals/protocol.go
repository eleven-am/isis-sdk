package approvals

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

const (
	// MinLifetimeSeconds is the smallest positive issuer lifetime.
	MinLifetimeSeconds = 1
	// MaxLifetimeSeconds is the fixed approval lifetime.
	MaxLifetimeSeconds = 300
	// InitialPollSeconds is the minimum polling interval and the CIBA slow-down increment.
	InitialPollSeconds = 5
	maxBindingBytes    = 2048
	maxDisplayRunes    = 1000
)

// IssuerError identifies an HTTP refusal and carries its OAuth error code.
type IssuerError struct {
	Code       string
	HTTPStatus int
}

var oauthCodeShape = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func (err *IssuerError) Error() string {
	code := err.Code
	if !oauthCodeShape.MatchString(code) {
		code = "invalid_response"
	}
	return fmt.Sprintf("isis approvals: issuer returned %s (%d)", code, err.HTTPStatus)
}

// RetryAfter interprets the issuer's Retry-After header as delay seconds or an HTTP date.
func RetryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}

func consumeDisposition(code string) Status {
	switch code {
	case "access_denied", "invalid_token", "invalid_grant":
		return Refused
	case "expired_token":
		return Expired
	default:
		return Unknown
	}
}
