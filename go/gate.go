package isis

import (
	"errors"
	"net/http"
)

const assertionHeader = "X-Isis-Assertion"

type Gate struct {
	verifier typedVerifier
}

func (issuer *Issuer) Gate(publicOrigin string) *Gate {
	return &Gate{verifier: issuer.typedVerifier(typeAssertion, canonicalOrigin(publicOrigin))}
}

func (gate *Gate) Verify(request *http.Request) (Caller, error) {
	assertion := request.Header.Get(assertionHeader)
	if assertion == "" {
		return Caller{}, ErrNoCredential
	}
	var claims callerClaims
	if _, err := gate.verifier.verify(request.Context(), assertion, &claims); err != nil {
		return Caller{}, err
	}
	return claims.caller("")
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
