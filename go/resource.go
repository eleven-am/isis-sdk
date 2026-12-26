package isis

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const metadataRoot = "/.well-known/oauth-protected-resource"

type ResourceConfig struct {
	URI           string
	Audience      string
	Introspection *Introspection
	PublicURL     func(*http.Request) *url.URL
}

type Resource struct {
	issuer        *Issuer
	audience      string
	metadataURL   string
	verifier      typedVerifier
	introspection *endpoint
	inactive      *inactiveTokens
	publicTarget  func(*http.Request) string
}

type presentedCredential struct {
	scheme string
	token  string
}

// Requirement is a scope condition a caller must meet: every listed scope (RequireScope) or at least
// one of them (RequireAnyScope).
type Requirement struct {
	scopes []string
	anyOf  bool
}

// RequireScope requires the caller to hold every one of scopes.
func RequireScope(scopes ...string) Requirement {
	return Requirement{scopes: scopes}
}

// RequireAnyScope requires the caller to hold at least one of scopes. List the least-privileged scope
// first: a refusal names only the first scope in its challenge. With no scopes nobody is admitted,
// unlike RequireScope with none.
func RequireAnyScope(scopes ...string) Requirement {
	return Requirement{scopes: scopes, anyOf: true}
}

// IsMetBy reports whether caller holds every scope of an all-of requirement, or at least one scope
// of an any-of requirement.
func (requirement Requirement) IsMetBy(caller Caller) bool {
	if requirement.anyOf {
		return slices.ContainsFunc(requirement.scopes, caller.HasScope)
	}
	return !slices.ContainsFunc(requirement.scopes, func(scope string) bool { return !caller.HasScope(scope) })
}

func (requirement Requirement) challengeScope() string {
	if requirement.anyOf {
		return strings.Join(requirement.scopes[:min(1, len(requirement.scopes))], " ")
	}
	return strings.Join(requirement.scopes, " ")
}

func (issuer *Issuer) Resource(config ResourceConfig) (*Resource, error) {
	location, err := url.Parse(config.URI)
	if err != nil || location.Scheme == "" || location.Host == "" {
		return nil, errors.New("isis: the resource URI must be an absolute URL")
	}
	address := canonicalAddress(location)
	audience := cmp.Or(config.Audience, address)
	resource := &Resource{
		issuer:       issuer,
		audience:     audience,
		metadataURL:  canonicalAddress(&url.URL{Scheme: location.Scheme, Host: location.Host}) + metadataRoot + strings.TrimRight(location.EscapedPath(), "/"),
		verifier:     issuer.typedVerifier(audience, issuer.profile.accessTokenTypes...),
		publicTarget: publicTargetOf(config.PublicURL, location, ""),
	}
	if config.Introspection != nil {
		if resource.introspection, err = issuer.introspectionEndpoint(*config.Introspection); err != nil {
			return nil, err
		}
		resource.inactive = newInactiveTokens()
	}
	return resource, nil
}

func (resource *Resource) MetadataURL() string {
	return resource.metadataURL
}

func (resource *Resource) Verify(request *http.Request) (Caller, error) {
	presented, err := readCredential(request.Header.Get("Authorization"))
	if err != nil {
		return Caller{}, err
	}
	claims, err := resource.authenticate(request, presented)
	if err != nil {
		return Caller{}, err
	}
	return claims.caller(resource.issuer.profile, CredentialOAuth)
}

func (resource *Resource) authenticate(request *http.Request, presented presentedCredential) (callerClaims, error) {
	if resource.introspection != nil && !isCompactJWS(presented.token) {
		return resource.authenticateOpaque(request, presented)
	}
	claims, err := resource.verifiedClaims(request.Context(), presented.token)
	if err != nil {
		return callerClaims{}, err
	}
	if err := resource.checkSender(request, presented, claims.thumbprint()); err != nil {
		return callerClaims{}, err
	}
	if resource.introspection == nil {
		return claims, nil
	}
	introspected, err := resource.introspect(request.Context(), presented.token)
	if err != nil {
		return callerClaims{}, err
	}
	if introspected.thumbprint() != claims.thumbprint() {
		return callerClaims{}, errBindingDisagrees
	}
	return introspected, nil
}

func (resource *Resource) authenticateOpaque(request *http.Request, presented presentedCredential) (callerClaims, error) {
	claims, err := resource.introspect(request.Context(), presented.token)
	if err != nil {
		return callerClaims{}, err
	}
	return claims, resource.checkSender(request, presented, claims.thumbprint())
}

func (resource *Resource) verifiedClaims(ctx context.Context, token string) (callerClaims, error) {
	payload, err := resource.verifier.verify(ctx, token)
	if err != nil {
		return callerClaims{}, err
	}
	claims, err := resource.issuer.profile.decodeClaims(payload)
	if err != nil {
		return callerClaims{}, err
	}
	if claims.carriesIdentityTokenClaims() && resource.issuer.profile.refusesIdentityTokenClaims() {
		return callerClaims{}, fmt.Errorf("%w: an identity token cannot be used as an access token", ErrMalformed)
	}
	return claims, nil
}

var compactJWS = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

func isCompactJWS(token string) bool {
	return compactJWS.MatchString(token)
}

func readCredential(authorization string) (presentedCredential, error) {
	scheme, token, found := strings.Cut(strings.TrimSpace(authorization), " ")
	token = strings.TrimSpace(token)
	switch {
	case !found && scheme == "":
		return presentedCredential{}, ErrNoCredential
	case strings.EqualFold(scheme, schemeBearer) && token != "":
		return presentedCredential{scheme: schemeBearer, token: token}, nil
	case strings.EqualFold(scheme, schemeDPoP) && token != "":
		return presentedCredential{scheme: schemeDPoP, token: token}, nil
	}
	return presentedCredential{}, ErrNoCredential
}

func (resource *Resource) checkSender(request *http.Request, presented presentedCredential, thumbprint string) error {
	switch {
	case presented.scheme == schemeBearer && thumbprint != "":
		return ErrSenderConstrained
	case presented.scheme == schemeBearer:
		return nil
	case thumbprint == "":
		return errUnboundDPoP
	}
	proofs := request.Header.Values(headerDPoP)
	switch {
	case len(proofs) == 0:
		return proofFailure(ProofMissing, "the request carries no DPoP proof")
	case len(proofs) > 1:
		return proofFailure(ProofTooMany, "the request carries more than one DPoP proof")
	}
	return resource.issuer.proofs.verify(request.Context(), dpopPresentation{
		proof:       proofs[0],
		method:      request.Method,
		target:      resource.publicTarget(request),
		accessToken: presented.token,
		thumbprint:  thumbprint,
	})
}

func (resource *Resource) Middleware(next http.Handler, requirements ...Requirement) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		caller, err := resource.Verify(request)
		if err != nil {
			resource.Refuse(response, request, err)
			return
		}
		for _, requirement := range requirements {
			if !requirement.IsMetBy(caller) {
				resource.RefuseScope(response, request, requirement)
				return
			}
		}
		next.ServeHTTP(response, request.WithContext(ContextWithCaller(request.Context(), caller)))
	})
}

// Refuse writes the answer for an error returned by Verify, as Middleware does: 503 without a
// challenge when signing keys, introspection or replay protection are unavailable; otherwise 401
// with the challenges of RFC 6750, RFC 9449 and RFC 9728. No credential gets a Bearer and a DPoP
// challenge; a missing or bad DPoP proof gets DPoP invalid_dpop_proof; a bound token sent as Bearer,
// or one whose binding disagrees with introspection, gets DPoP invalid_token; and any other error gets
// invalid_token under the scheme the caller used. Every challenge names the resource metadata URL,
// and DPoP challenges list the accepted algorithms. request is the refused request, whose scheme
// picks the challenge.
func (resource *Resource) Refuse(response http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, ErrKeysUnavailable), errors.Is(err, ErrIntrospectionUnavailable), errors.Is(err, ErrReplayUnavailable):
		http.Error(response, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
	case errors.Is(err, ErrNoCredential):
		resource.challenge(response, http.StatusUnauthorized, resource.challengeLine(schemeBearer), resource.challengeLine(schemeDPoP))
	case errors.Is(err, ErrDPoPProof):
		resource.challenge(response, http.StatusUnauthorized, resource.challengeLine(schemeDPoP, challengeParameter{"error", codeInvalidDPoPProof}))
	case errors.Is(err, ErrSenderConstrained):
		resource.challenge(response, http.StatusUnauthorized, resource.challengeLine(schemeDPoP, challengeParameter{"error", codeInvalidToken}))
	default:
		resource.challenge(response, http.StatusUnauthorized, resource.challengeLine(presentedScheme(request), challengeParameter{"error", codeInvalidToken}))
	}
}

// RefuseScope writes the 403 insufficient_scope answer for a verified caller that does not meet
// requirement, as Middleware does. The challenge, under the scheme the caller used, lists every
// scope of an all-of requirement, or only the first scope of an any-of one, and names the resource
// metadata URL (RFC 6750 section 3.1).
func (resource *Resource) RefuseScope(response http.ResponseWriter, request *http.Request, requirement Requirement) {
	resource.challenge(response, http.StatusForbidden, resource.challengeLine(presentedScheme(request),
		challengeParameter{"error", codeInsufficientScope},
		challengeParameter{"scope", requirement.challengeScope()},
	))
}

func presentedScheme(request *http.Request) string {
	if presented, err := readCredential(request.Header.Get("Authorization")); err == nil {
		return presented.scheme
	}
	return schemeBearer
}

func (resource *Resource) challengeLine(scheme string, parameters ...challengeParameter) string {
	if scheme == schemeDPoP {
		parameters = append(parameters, challengeParameter{"algs", dpopAlgorithmNames()})
	}
	return formatChallenge(scheme, append(parameters, challengeParameter{"resource_metadata", resource.metadataURL})...)
}

func (resource *Resource) challenge(response http.ResponseWriter, status int, lines ...string) {
	for _, line := range lines {
		response.Header().Add(headerWWWAuthenticate, line)
	}
	http.Error(response, http.StatusText(status), status)
}

func publicTargetOf(configured func(*http.Request) *url.URL, origin *url.URL, prefix string) func(*http.Request) string {
	if configured != nil {
		return func(request *http.Request) string {
			if public := configured(request); public != nil {
				return public.String()
			}
			return ""
		}
	}
	return func(request *http.Request) string {
		path := requestPath(request.RequestURI)
		if request.RequestURI == "" {
			path = request.URL.EscapedPath()
		}
		if prefix != "" {
			var ok bool
			path, ok = mountedPath(prefix, path)
			if !ok {
				return ""
			}
		}
		return origin.Scheme + "://" + origin.Host + path
	}
}
