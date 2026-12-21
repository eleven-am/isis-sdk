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
}

type Resource struct {
	issuer        *Issuer
	uri           string
	metadataURL   string
	verifier      typedVerifier
	introspection *endpoint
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
		issuer:      issuer,
		uri:         address,
		metadataURL: canonicalAddress(&url.URL{Scheme: location.Scheme, Host: location.Host}) + metadataRoot + strings.TrimRight(location.EscapedPath(), "/"),
		verifier:    issuer.typedVerifier(typeAccessToken, address),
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
	token, err := bearerToken(request.Header.Get("Authorization"))
	if err != nil {
		return Caller{}, err
	}
	var claims callerClaims
	if _, err := resource.verifier.verify(request.Context(), token, &claims); err != nil {
		return Caller{}, err
	}
	if claims.Confirmation != nil {
		return Caller{}, ErrSenderConstrained
	}
	if resource.introspection != nil {
		return resource.introspect(request.Context(), token)
	}
	return claims.caller(CredentialOAuth)
}

func bearerToken(authorization string) (string, error) {
	scheme, token, found := strings.Cut(strings.TrimSpace(authorization), " ")
	switch {
	case !found && scheme == "":
		return "", ErrNoCredential
	case strings.EqualFold(scheme, schemeDPoP):
		return "", ErrSenderConstrained
	case !strings.EqualFold(scheme, schemeBearer) || strings.TrimSpace(token) == "":
		return "", ErrNoCredential
	}
	return strings.TrimSpace(token), nil
}

func (resource *Resource) Middleware(next http.Handler, requirements ...Requirement) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		caller, err := resource.Verify(request)
		if err != nil {
			resource.refuse(response, err)
			return
		}
		for _, requirement := range requirements {
			if missing := requirement.missingFrom(caller); len(missing) > 0 {
				resource.refuseScope(response, missing)
				return
			}
		}
		next.ServeHTTP(response, request.WithContext(ContextWithCaller(request.Context(), caller)))
	})
}

func (resource *Resource) refuse(response http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrKeysUnavailable), errors.Is(err, ErrIntrospectionUnavailable):
		http.Error(response, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
	case errors.Is(err, ErrNoCredential):
		resource.challenge(response, http.StatusUnauthorized)
	default:
		resource.challenge(response, http.StatusUnauthorized, challengeParameter{"error", codeInvalidToken})
	}
}

func (resource *Resource) refuseScope(response http.ResponseWriter, missing []string) {
	resource.challenge(response, http.StatusForbidden,
		challengeParameter{"error", codeInsufficientScope},
		challengeParameter{"scope", strings.Join(missing, " ")},
	)
}

func (resource *Resource) challenge(response http.ResponseWriter, status int, parameters ...challengeParameter) {
	parameters = append(parameters, challengeParameter{"resource_metadata", resource.metadataURL})
	response.Header().Set(headerWWWAuthenticate, formatChallenge(schemeBearer, parameters...))
	http.Error(response, http.StatusText(status), status)
}
