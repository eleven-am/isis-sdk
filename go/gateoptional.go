package isis

import (
	"fmt"
	"net/http"
	"strings"
)

// identityHeaderPrefix starts every header the gate owns. Header names compare in lower case with
// underscores read as hyphens, because proxies and servers commonly normalise them to the same name.
const identityHeaderPrefix = "x-isis-"

// VerifyOptional is Verify for a path where signing in is optional. A request with no assertion, or
// an empty one, is anonymous: it returns no caller, false and no error. A request with an assertion
// returns exactly what Verify returns, so an invalid, expired, replayed or mis-bound assertion is
// an error and never anonymous. A request with no assertion but a non-empty x-isis-* identity
// header is refused with ErrMalformed, because the gate would have sent the assertion with them.
// WithTrustedProxies is checked first, and an untrusted peer gets ErrUntrustedSource even when the
// request is anonymous. Like Verify, call it once per request.
func (gate *Gate) VerifyOptional(request *http.Request) (Caller, bool, error) {
	if err := gate.checks.checkPeer(request); err != nil {
		return Caller{}, false, err
	}
	assertion := request.Header.Get(gate.header)
	if assertion == "" {
		if name, found := identityHeaderWithoutAssertion(request); found {
			return Caller{}, false, fmt.Errorf("%w: %s without an assertion", ErrMalformed, name)
		}
		return Caller{}, false, nil
	}
	caller, err := gate.verifyAssertion(request, assertion)
	if err != nil {
		return Caller{}, false, err
	}
	return caller, true, nil
}

// OptionalMiddleware is Middleware for a path where signing in is optional. It verifies each
// request with VerifyOptional and calls next with the caller in the request context
// (ContextWithCaller) when there is one; an anonymous request reaches next with no caller, so
// CallerFrom returns false. A failure is answered as Middleware answers it. Every response carries
// Vary: Cookie, Authorization, because the same URL differs by credential.
func (gate *Gate) OptionalMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Add("Vary", "Cookie, Authorization")
		caller, present, err := gate.VerifyOptional(request)
		if err != nil {
			status := refusalStatus(err, http.StatusUnauthorized)
			http.Error(response, http.StatusText(status), status)
			return
		}
		if present {
			request = request.WithContext(ContextWithCaller(request.Context(), caller))
		}
		next.ServeHTTP(response, request)
	})
}

// identityHeaderWithoutAssertion returns the name of a non-empty x-isis-* header on the request.
func identityHeaderWithoutAssertion(request *http.Request) (string, bool) {
	for name, values := range request.Header {
		normalised := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		if !strings.HasPrefix(normalised, identityHeaderPrefix) {
			continue
		}
		for _, value := range values {
			if value != "" {
				return normalised, true
			}
		}
	}
	return "", false
}
