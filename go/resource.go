package isis

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const metadataRoot = "/.well-known/oauth-protected-resource"

type ResourceConfig struct {
	URI           string
	Introspection *Introspection
	PublicURL     func(*http.Request) *url.URL
}

type Resource struct {
	issuer        *Issuer
	uri           string
	metadataURL   string
	verifier      typedVerifier
	introspection *endpoint
	publicTarget  func(*http.Request) string
}

type presentedCredential struct {
	scheme string
	token  string
}

type Requirement struct {
	scopes []string
}

func RequireScope(scopes ...string) Requirement {
	return Requirement{scopes: scopes}
}

func (requirement Requirement) missingFrom(caller Caller) []string {
	return slices.DeleteFunc(slices.Clone(requirement.scopes), caller.HasScope)
}

func (issuer *Issuer) Resource(config ResourceConfig) (*Resource, error) {
	location, err := url.Parse(config.URI)
	if err != nil || location.Scheme == "" || location.Host == "" {
		return nil, errors.New("isis: the resource URI must be an absolute URL")
	}
	address := canonicalAddress(location)
	resource := &Resource{
		issuer:       issuer,
		uri:          address,
		metadataURL:  canonicalAddress(&url.URL{Scheme: location.Scheme, Host: location.Host}) + metadataRoot + strings.TrimRight(location.EscapedPath(), "/"),
		verifier:     issuer.typedVerifier(typeAccessToken, address),
		publicTarget: publicTargetOf(config.PublicURL, location),
	}
	if config.Introspection != nil {
		if resource.introspection, err = issuer.introspectionEndpoint(*config.Introspection); err != nil {
			return nil, err
		}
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
	var claims callerClaims
	if _, err := resource.verifier.verify(request.Context(), presented.token, &claims); err != nil {
		return Caller{}, err
	}
	if err := resource.checkSender(request, presented, claims.thumbprint()); err != nil {
		return Caller{}, err
	}
	if resource.introspection != nil {
		introspected, err := resource.introspect(request.Context(), presented.token)
		if err != nil {
			return Caller{}, err
		}
		if introspected.thumbprint() != claims.thumbprint() {
			return Caller{}, errBindingDisagrees
		}
		claims = introspected
	}
	return claims.caller(CredentialOAuth)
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
	return resource.issuer.proofs.verify(dpopPresentation{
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
			resource.refuse(response, request, err)
			return
		}
		for _, requirement := range requirements {
			if missing := requirement.missingFrom(caller); len(missing) > 0 {
				resource.refuseScope(response, request, missing)
				return
			}
		}
		next.ServeHTTP(response, request.WithContext(ContextWithCaller(request.Context(), caller)))
	})
}

func (resource *Resource) refuse(response http.ResponseWriter, request *http.Request, err error) {
	switch {
	case errors.Is(err, ErrKeysUnavailable), errors.Is(err, ErrIntrospectionUnavailable):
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

func (resource *Resource) refuseScope(response http.ResponseWriter, request *http.Request, missing []string) {
	resource.challenge(response, http.StatusForbidden, resource.challengeLine(presentedScheme(request),
		challengeParameter{"error", codeInsufficientScope},
		challengeParameter{"scope", strings.Join(missing, " ")},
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

func publicTargetOf(configured func(*http.Request) *url.URL, origin *url.URL) func(*http.Request) string {
	if configured != nil {
		return func(request *http.Request) string {
			if public := configured(request); public != nil {
				return public.String()
			}
			return ""
		}
	}
	return func(request *http.Request) string {
		if request.RequestURI == "" {
			return origin.Scheme + "://" + origin.Host + request.URL.EscapedPath()
		}
		return origin.Scheme + "://" + origin.Host + requestPath(request.RequestURI)
	}
}
