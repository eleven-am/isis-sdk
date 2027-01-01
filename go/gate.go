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
		target:    publicTargetOf(nil, public, checks.prefix),
		replays:   issuer.replays,
		issuerURL: issuer.url,
		verifier:  issuer.typedVerifier(profile.gateAudience(audience), profile.assertionType),
		header:    profile.assertionHeader,
		profile:   profile,
		checks:    checks,
	}, nil
}

// Verify returns the caller the assertion describes. Every isis assertion requires
// htm and htu matching the method and public URL, ignoring query and fragment.
// Its nonempty jti is remembered through exp plus the configured leeway.
// A second presentation fails with ErrInvalidToken. A replay store failure
// returns ErrReplayUnavailable. The upstream gate owns the lifetime of Standard
// assertions, which bypass binding and replay. WithTrustedProxies first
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
	return gate.verifyAssertion(request, assertion)
}

// verifyAssertion checks a present assertion; the peer check has already passed.
func (gate *Gate) verifyAssertion(request *http.Request, assertion string) (Caller, error) {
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
	if !gate.profile.isStandard() {
		caller.Namespaces, err = claims.gateNamespaces(caller)
		if err != nil {
			return Caller{}, err
		}
	}
	if err := gate.checks.checkOrigin(request, caller); err != nil {
		return Caller{}, err
	}
	caller.isisGateVerified = !gate.profile.isStandard()
	if caller.isisGateVerified {
		caller.readGateConfirmation(gate.issuerURL)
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
			refuse(response, err)
			return
		}
		next.ServeHTTP(response, request.WithContext(ContextWithCaller(request.Context(), caller)))
	})
}

// refuse answers a failed verification with the status refusalStatus gives it.
func refuse(response http.ResponseWriter, err error) {
	status := refusalStatus(err, http.StatusUnauthorized)
	http.Error(response, http.StatusText(status), status)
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
	if claims.Method == nil || *claims.Method == "" || claims.Target == nil {
		return fmt.Errorf("%w: the assertion needs htm and htu", ErrMalformed)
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

// rememberAssertion records the assertion's jti until the verifier would refuse the assertion for
// its exp, so that no instant at which it still verifies lets a replay in.
func (gate *Gate) rememberAssertion(ctx context.Context, claims callerClaims) error {
	if claims.TokenID == "" {
		return fmt.Errorf("%w: the assertion needs a nonempty jti", ErrMalformed)
	}
	fresh, err := gate.replays.Remember(ctx, "assertion\n"+gate.issuerURL+"\n"+claims.TokenID, gate.verifier.refusedFrom(claims.Expiry.Time()))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReplayUnavailable, err)
	}
	if !fresh {
		return fmt.Errorf("%w: the assertion has been used before", ErrInvalidToken)
	}
	return nil
}
