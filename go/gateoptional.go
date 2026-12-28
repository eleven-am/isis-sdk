package isis

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// varyOnCredentials names the request headers that decide who the caller is. Every optional response
// varies on them, because the same URL answers a member and an anonymous visitor differently.
var varyOnCredentials = []string{"Cookie", "Authorization"}

// identityHeaders is the closed list of headers the gate sends with a verified caller (the
// identity_header_names of the anonymous.json vector). Names compare in lower case with underscores
// read as hyphens, because proxies and servers commonly normalise them to the same name. Other
// x-isis-* headers, such as the x-isis-vary hint, are not identity and are ignored.
var identityHeaders = map[string]bool{
	"x-isis-subject-type":       true,
	"x-isis-user-id":            true,
	"x-isis-user-email":         true,
	"x-isis-user-name":          true,
	"x-isis-user-given-name":    true,
	"x-isis-user-family-name":   true,
	"x-isis-groups":             true,
	"x-isis-service-id":         true,
	"x-isis-service-name":       true,
	"x-isis-service-slug":       true,
	"x-isis-service-owner-id":   true,
	"x-isis-credential":         true,
	"x-isis-client-id":          true,
	"x-isis-scopes":             true,
	"x-isis-credential-expires": true,
	"x-isis-assertion":          true,
}

// VerifyOptional is Verify for a path where signing in is optional. A request with no assertion, or
// an empty one, is anonymous: it returns no caller, false and no error. A request with an assertion
// returns exactly what Verify returns, so an invalid, expired, replayed or mis-bound assertion is
// an error and never anonymous. A request with no assertion but a non-empty identity header (the
// closed list in the anonymous.json vector; the x-isis-vary hint is not one) is refused with
// ErrMalformed, because the gate would have sent the assertion with them.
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
// CallerFrom returns false. A failure is answered as Middleware answers it. Every response, refusals
// included, carries Vary: Cookie, Authorization, merged with any Vary the handler sets or adds.
func (gate *Gate) OptionalMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		varying := &varyingWriter{ResponseWriter: response}
		defer varying.mergeVary()
		response = varying
		caller, present, err := gate.VerifyOptional(request)
		if err != nil {
			refuse(response, err)
			return
		}
		if present {
			request = request.WithContext(ContextWithCaller(request.Context(), caller))
		}
		next.ServeHTTP(response, request)
	})
}

// identityHeaderWithoutAssertion returns the name of a non-empty identity header on the request.
func identityHeaderWithoutAssertion(request *http.Request) (string, bool) {
	for name, values := range request.Header {
		normalised := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		if !identityHeaders[normalised] {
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

// varyingWriter merges the credential headers into Vary when the response header is written, so a
// handler that sets Vary instead of adding to it cannot drop them.
type varyingWriter struct {
	http.ResponseWriter
	written bool
}

func (writer *varyingWriter) WriteHeader(status int) {
	writer.mergeVary()
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *varyingWriter) Write(body []byte) (int, error) {
	writer.mergeVary()
	return writer.ResponseWriter.Write(body)
}

// Flush sends the header (merging Vary first) and any buffered data, when the writer can flush.
func (writer *varyingWriter) Flush() {
	writer.mergeVary()
	if flusher, ok := writer.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (writer *varyingWriter) Unwrap() http.ResponseWriter { return writer.ResponseWriter }

func (writer *varyingWriter) mergeVary() {
	if writer.written {
		return
	}
	writer.written = true
	header := writer.Header()
	tokens := splitVary(header.Values("Vary"))
	if slices.Contains(tokens, "*") {
		return
	}
	for _, name := range varyOnCredentials {
		if !slices.ContainsFunc(tokens, func(token string) bool { return strings.EqualFold(token, name) }) {
			tokens = append(tokens, name)
		}
	}
	header.Set("Vary", strings.Join(tokens, ", "))
}

func splitVary(values []string) []string {
	var tokens []string
	for _, value := range values {
		for _, token := range strings.Split(value, ",") {
			if token = strings.TrimSpace(token); token != "" {
				tokens = append(tokens, token)
			}
		}
	}
	return tokens
}
