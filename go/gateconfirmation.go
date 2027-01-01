package isis

import (
	"encoding/json"
	"math"
	"net/url"
	"strings"
	"time"
)

// gateConfirmation carries only metadata taken from the verified Isis gate assertion.
type gateConfirmation struct {
	issuer        string
	kind          string
	target        string
	applicationID string
	clientID      string
}

func (caller *Caller) readGateConfirmation(issuer string) {
	if caller.Kind != SubjectUser {
		return
	}
	var claims struct {
		Kind   string          `json:"confirmation_kind"`
		AppID  string          `json:"confirmation_app_id"`
		Target string          `json:"htu"`
		At     json.RawMessage `json:"passkey_confirmed_at"`
	}
	if caller.Claims(&claims) != nil {
		return
	}
	if !(claims.Kind == "session" && caller.Credential == CredentialSession && claims.AppID != "" ||
		claims.Kind == "assistant" && caller.Credential == CredentialOAuth && caller.ClientID != "") {
		return
	}
	caller.confirmation = gateConfirmation{issuer: issuer, kind: claims.Kind, target: claims.Target, applicationID: claims.AppID, clientID: caller.ClientID}
	var seconds float64
	if json.Unmarshal(claims.At, &seconds) == nil && seconds > 0 && seconds <= maxCredentialExpiry && math.Trunc(seconds) == seconds {
		caller.PasskeyConfirmedAt = time.Unix(int64(seconds), 0).UTC()
	}
}

// ConfirmedWithin reports whether a verified gate assertion carries a passkey confirmation younger
// than window at now. A future timestamp beyond 60 seconds is refused.
func (caller Caller) ConfirmedWithin(window time.Duration, now time.Time) bool {
	if caller.confirmation.kind == "" || caller.PasskeyConfirmedAt.IsZero() || window <= 0 {
		return false
	}
	age := now.Sub(caller.PasskeyConfirmedAt)
	return age >= -time.Minute && age < window
}

// ConfirmURL returns the Isis confirmation page, or empty when the caller has no confirmation
// context. An optional browser return may be a same-origin URL or a root-relative path. Assistant
// confirmation uses the existing assistant URL and ignores returnTo.
func (caller Caller) ConfirmURL(returnTo ...string) string {
	info := caller.confirmation
	switch info.kind {
	case "assistant":
		back := "/?" + url.Values{"confirm_for_assistant": {info.clientID}}.Encode()
		return info.issuer + "/confirm?" + url.Values{"return": {back}}.Encode()
	case "session":
		if len(returnTo) > 1 {
			return ""
		}
		target, err := url.Parse(info.target)
		if err != nil || target.Host == "" || target.User != nil {
			return ""
		}
		origin := originOf(target)
		back := origin + "/"
		if len(returnTo) == 1 && returnTo[0] != "" {
			back = returnTo[0]
			if strings.HasPrefix(back, "/") && !strings.HasPrefix(back, "//") {
				back = origin + back
			}
		}
		local := "/?" + url.Values{"confirm_for_app": {info.applicationID}, "return": {back}}.Encode()
		return info.issuer + "/confirm?" + url.Values{"passkey": {"true"}, "return": {local}}.Encode()
	default:
		return ""
	}
}
