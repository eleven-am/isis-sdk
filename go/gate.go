package isis

import (
	"errors"
	"net/http"
)

// Gate verifies the identity assertion the gate in front of an application signs into a request
// header.
type Gate struct {
	verifier typedVerifier
	header   string
	profile  Profile
	checks   gateChecks
}

// Gate returns a Gate for the application whose public origin is audience. By default it verifies the
// assertion and nothing else; GateOption values add the proxy-peer and Origin checks. It returns an
// error when the profile has no assertion settings, the audience is empty, or an option is invalid.
func (issuer *Issuer) Gate(audience string, options ...GateOption) (*Gate, error) {
	profile := issuer.profile
	switch {
	case profile.assertionHeader == "":
		return nil, errors.New("isis: the profile has no assertion settings; set AssertionType and AssertionHeader")
	case audience == "":
		return nil, errors.New("isis: a gate needs the audience its assertions carry")
	}
	var checks gateChecks
	for _, option := range options {
		if err := option(&checks); err != nil {
			return nil, err
		}
	}
	return &Gate{
		verifier: issuer.typedVerifier(profile.gateAudience(audience), profile.assertionType),
		header:   profile.assertionHeader,
		profile:  profile,
		checks:   checks,
	}, nil
}

// Verify returns the caller the request's assertion describes. With WithTrustedProxies it first
// refuses a request whose peer is outside the listed prefixes (ErrUntrustedSource); with
// WithSessionOrigins it refuses a session caller whose Origin header is not an allowed origin
// (ErrCrossOrigin).
func (gate *Gate) Verify(request *http.Request) (Caller, error) {
	if err := gate.checks.checkPeer(request); err != nil {
		return Caller{}, err
	}
	assertion := request.Header.Get(gate.header)
	if assertion == "" {
		return Caller{}, ErrNoCredential
	}
	payload, err := gate.verifier.verify(request.Context(), assertion)
	if err != nil {
		return Caller{}, err
	}
	claims, err := gate.profile.decodeClaims(payload)
	if err != nil {
		return Caller{}, err
	}
	caller, err := claims.caller(gate.profile, gate.profile.gateCredential())
	if err != nil {
		return Caller{}, err
	}
	if err := gate.checks.checkOrigin(request, caller); err != nil {
		return Caller{}, err
	}
	return caller, nil
}

// Middleware verifies each request with Verify and calls next with the caller in the request
// context (ContextWithCaller). A failure is answered without calling next: 403 for ErrUntrustedSource
// and ErrCrossOrigin, 503 for ErrKeysUnavailable, 401 otherwise.
func (gate *Gate) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		caller, err := gate.Verify(request)
		if err != nil {
			status := refusalStatus(err, http.StatusUnauthorized)
			http.Error(response, http.StatusText(status), status)
			return
		}
		next.ServeHTTP(response, request.WithContext(ContextWithCaller(request.Context(), caller)))
	})
}

func refusalStatus(err error, rejected int) int {
	switch {
	case errors.Is(err, ErrKeysUnavailable):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrUntrustedSource), errors.Is(err, ErrCrossOrigin):
		return http.StatusForbidden
	}
	return rejected
}
