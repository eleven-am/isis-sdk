package isis

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// Gate verifies the identity assertion the gate in front of an application signs into a request
// header.
type Gate struct {
	verifier  typedVerifier
	header    string
	profile   Profile
	checks    gateChecks
	target    func(*http.Request) string
	replays   ReplayStore
	issuerURL string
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
	public, err := url.Parse(audience)
	if err != nil || public.Host == "" {
		public = &url.URL{}
	}
	return &Gate{
		target:    publicTargetOf(nil, public),
		replays:   issuer.replays,
		issuerURL: issuer.url,
		verifier:  issuer.typedVerifier(profile.gateAudience(audience), profile.assertionType),
		header:    profile.assertionHeader,
		profile:   profile,
		checks:    checks,
	}, nil
}

// Verify returns the caller the request's assertion describes. An isis assertion that carries htm
// and htu must match the request's method and its URL at the application's public origin (query and
// fragment ignored); one that carries only one of them is malformed, and one that carries neither,
// from an older isis server, is not bound to a request. Every isis assertion with a jti is accepted
// once, and remembered until its exp plus the clock leeway, as long as the verifier would accept it:
// a second presentation fails with ErrInvalidToken, and a replay store that cannot record it with
// ErrReplayUnavailable. Assertions of a Standard profile are neither bound nor remembered:
// the gate in front of the application owns their lifetime. With WithTrustedProxies it first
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
	if !gate.profile.isStandard() {
		if err := gate.checkBinding(claims, request); err != nil {
			return Caller{}, err
		}
		if err := gate.rememberAssertion(request.Context(), claims); err != nil {
			return Caller{}, err
		}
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
// and ErrCrossOrigin, 503 for ErrKeysUnavailable and ErrReplayUnavailable, 401 otherwise.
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
	case errors.Is(err, ErrKeysUnavailable), errors.Is(err, ErrReplayUnavailable):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrUntrustedSource), errors.Is(err, ErrCrossOrigin):
		return http.StatusForbidden
	}
	return rejected
}

func (gate *Gate) checkBinding(claims callerClaims, request *http.Request) error {
	if claims.Method == nil && claims.Target == nil {
		return nil
	}
	if claims.Method == nil || claims.Target == nil {
		return fmt.Errorf("%w: malformed: the assertion carries only one of htm and htu", ErrInvalidToken)
	}
	if *claims.Method != request.Method {
		return fmt.Errorf("%w: the assertion is for another method", ErrInvalidToken)
	}
	claimed := normalizedTarget(*claims.Target)
	if claimed == "" || claimed != normalizedTarget(gate.target(request)) {
		return fmt.Errorf("%w: the assertion is for another URL", ErrInvalidToken)
	}
	return nil
}

// rememberAssertion records the assertion's jti until the verifier would no longer accept it: its
// exp plus the issuer's clock leeway. A shorter record would let a replay in at the end of the leeway.
func (gate *Gate) rememberAssertion(ctx context.Context, claims callerClaims) error {
	if claims.TokenID == "" {
		return nil
	}
	fresh, err := gate.replays.Remember(ctx, "assertion\n"+gate.issuerURL+"\n"+claims.TokenID, claims.Expiry.Time().Add(gate.verifier.issuer.leeway))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReplayUnavailable, err)
	}
	if !fresh {
		return fmt.Errorf("%w: the assertion has been used before", ErrInvalidToken)
	}
	return nil
}
