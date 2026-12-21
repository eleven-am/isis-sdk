package isis

import (
	"errors"
	"net/http"
)

type Gate struct {
	verifier typedVerifier
	header   string
	profile  Profile
}

func (issuer *Issuer) Gate(audience string) (*Gate, error) {
	profile := issuer.profile
	switch {
	case profile.assertionHeader == "":
		return nil, errors.New("isis: the profile has no assertion settings; set AssertionType and AssertionHeader")
	case audience == "":
		return nil, errors.New("isis: a gate needs the audience its assertions carry")
	}
	return &Gate{
		verifier: issuer.typedVerifier(profile.assertionType, profile.gateAudience(audience)),
		header:   profile.assertionHeader,
		profile:  profile,
	}, nil
}

func (gate *Gate) Verify(request *http.Request) (Caller, error) {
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
	return claims.caller(gate.profile, gate.profile.gateCredential())
}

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
	if errors.Is(err, ErrKeysUnavailable) {
		return http.StatusServiceUnavailable
	}
	return rejected
}
