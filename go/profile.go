package isis

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	typeJWT              = "JWT"
	mediaTypePrefix      = "application/"
	defaultGroupsClaim   = "groups"
	isisAssertionHeader  = "X-Isis-Assertion"
	profileIsisAlgorithm = jose.RS256
)

var (
	supportedAlgorithms = []jose.SignatureAlgorithm{
		jose.RS256, jose.RS384, jose.RS512,
		jose.PS256, jose.PS384, jose.PS512,
		jose.ES256, jose.ES384, jose.ES512,
		jose.EdDSA,
	}
	unadvertisedAlgorithms = []jose.SignatureAlgorithm{jose.RS256}
)

type profileKind int

const (
	kindIsis profileKind = iota + 1
	kindStandard
)

type AssertionAudience string

const (
	AssertionAudienceIssuer   AssertionAudience = "issuer"
	AssertionAudienceEndpoint AssertionAudience = "endpoint"
)

type Profile struct {
	kind                    profileKind
	algorithms              []jose.SignatureAlgorithm
	accessTokenTypes        []string
	assertionType           string
	assertionHeader         string
	groupsPath              []string
	clientAssertionAudience AssertionAudience
}

func ProfileIsis() Profile {
	return Profile{
		kind:             kindIsis,
		algorithms:       []jose.SignatureAlgorithm{profileIsisAlgorithm},
		accessTokenTypes: []string{typeAccessToken},
		assertionType:    typeAssertion,
		assertionHeader:  isisAssertionHeader,
		groupsPath:       []string{defaultGroupsClaim},
	}
}

type StandardProfile struct {
	Algorithms       []string
	AccessTokenTypes []string
	AssertionType    string
	AssertionHeader  string
	GroupsClaim      []string

	ClientAssertionAudience AssertionAudience
}

func Standard(config StandardProfile) (Profile, error) {
	algorithms, err := standardAlgorithms(config.Algorithms)
	if err != nil {
		return Profile{}, err
	}
	groupsPath, err := standardGroupsPath(config.GroupsClaim)
	if err != nil {
		return Profile{}, err
	}
	accessTokenTypes, err := standardAccessTokenTypes(config.AccessTokenTypes)
	if err != nil {
		return Profile{}, err
	}
	clientAssertionAudience, err := standardAssertionAudience(config.ClientAssertionAudience)
	if err != nil {
		return Profile{}, err
	}
	if (config.AssertionType == "") != (config.AssertionHeader == "") {
		return Profile{}, errors.New("isis: AssertionType and AssertionHeader must be set together")
	}
	return Profile{
		kind:             kindStandard,
		algorithms:       algorithms,
		accessTokenTypes: accessTokenTypes,
		assertionType:    config.AssertionType,
		assertionHeader:  config.AssertionHeader,
		groupsPath:       groupsPath,

		clientAssertionAudience: clientAssertionAudience,
	}, nil
}

func standardAlgorithms(names []string) ([]jose.SignatureAlgorithm, error) {
	switch {
	case names == nil:
		return nil, nil
	case len(names) == 0:
		return nil, errors.New("isis: Algorithms must not be empty")
	}
	algorithms := make([]jose.SignatureAlgorithm, 0, len(names))
	for _, name := range names {
		algorithm := jose.SignatureAlgorithm(name)
		if !slices.Contains(supportedAlgorithms, algorithm) {
			return nil, fmt.Errorf("isis: the signing algorithm %q is not allowed in a profile", name)
		}
		algorithms = append(algorithms, algorithm)
	}
	return algorithms, nil
}

func standardAssertionAudience(audience AssertionAudience) (AssertionAudience, error) {
	switch audience {
	case "", AssertionAudienceIssuer:
		return AssertionAudienceIssuer, nil
	case AssertionAudienceEndpoint:
		return AssertionAudienceEndpoint, nil
	}
	return "", fmt.Errorf("isis: ClientAssertionAudience %q is not %q or %q", audience, AssertionAudienceIssuer, AssertionAudienceEndpoint)
}

func standardAccessTokenTypes(types []string) ([]string, error) {
	switch {
	case types == nil:
		return []string{typeAccessToken}, nil
	case len(types) == 0:
		return nil, errors.New("isis: AccessTokenTypes must not be empty")
	case slices.ContainsFunc(types, isBlank):
		return nil, errors.New("isis: AccessTokenTypes cannot contain an empty type")
	}
	return slices.Clone(types), nil
}

func isBlank(text string) bool {
	return strings.TrimSpace(text) == ""
}

func standardGroupsPath(path []string) ([]string, error) {
	switch {
	case path == nil:
		return []string{defaultGroupsClaim}, nil
	case len(path) == 0:
		return nil, errors.New("isis: GroupsClaim needs at least one name")
	}
	if slices.Contains(path, "") {
		return nil, errors.New("isis: a GroupsClaim path cannot contain an empty name")
	}
	return slices.Clone(path), nil
}

func (profile Profile) isBuilt() bool {
	return profile.kind != 0
}

func (profile Profile) isStandard() bool {
	return profile.kind == kindStandard
}

func (profile Profile) signingAlgorithms(advertised []string) ([]jose.SignatureAlgorithm, error) {
	switch {
	case profile.algorithms != nil:
		return profile.algorithms, nil
	case len(advertised) == 0:
		return unadvertisedAlgorithms, nil
	}
	accepted := []jose.SignatureAlgorithm{}
	for _, algorithm := range supportedAlgorithms {
		if slices.Contains(advertised, string(algorithm)) {
			accepted = append(accepted, algorithm)
		}
	}
	if len(accepted) == 0 {
		return nil, fmt.Errorf("isis: the issuer advertises no accepted signing algorithm, only %s", strings.Join(advertised, ", "))
	}
	return accepted, nil
}

func (profile Profile) matchesType(expected []string, headers map[jose.HeaderKey]any) bool {
	declared, present := headers[jose.HeaderType]
	text, isText := declared.(string)
	return slices.ContainsFunc(expected, func(candidate string) bool {
		switch {
		case !profile.isStandard():
			return isText && text == candidate
		case mediaType(candidate) == mediaType(typeJWT) && !present:
			return true
		}
		return isText && mediaType(text) == mediaType(candidate)
	})
}

func (profile Profile) logoutTokenTypes() []string {
	if profile.isStandard() {
		return []string{typeLogoutToken, typeJWT}
	}
	return []string{typeLogoutToken}
}

func (profile Profile) assertionAudience(issuerURL string, endpointURL string) string {
	if profile.clientAssertionAudience == AssertionAudienceEndpoint {
		return endpointURL
	}
	return issuerURL
}

func (profile Profile) refusesIdentityTokenClaims() bool {
	return !slices.ContainsFunc(profile.accessTokenTypes, func(accepted string) bool {
		return mediaType(accepted) != mediaType(typeAccessToken)
	})
}

func (profile Profile) postsClientSecret(advertised []string) bool {
	return profile.isStandard() && !slices.Contains(advertised, methodClientSecretBasic) && slices.Contains(advertised, methodClientSecretPost)
}

func (profile Profile) acceptsDiscoveryFallback() bool {
	return profile.isStandard()
}

func (profile Profile) displayName(name string, preferred json.RawMessage) (string, error) {
	if name != "" || !profile.isStandard() || isAbsent(preferred) {
		return name, nil
	}
	var username string
	if err := json.Unmarshal(preferred, &username); err != nil {
		return "", fmt.Errorf("%w: preferred_username must be a string", ErrMalformed)
	}
	return username, nil
}

func mediaType(name string) string {
	return strings.TrimPrefix(strings.ToLower(name), mediaTypePrefix)
}

func (profile Profile) requiresSessionID() bool {
	return !profile.isStandard()
}

func (profile Profile) gateCredential() Credential {
	if profile.isStandard() {
		return CredentialSession
	}
	return ""
}

func (profile Profile) gateAudience(audience string) string {
	if profile.isStandard() {
		return audience
	}
	return canonicalAddressOf(audience)
}

func (profile Profile) checkIntrospectionIssuer(declared *string, expected string) error {
	switch {
	case declared == nil && profile.isStandard():
		return nil
	case declared == nil || *declared != expected:
		return errTokenIssuer
	}
	return nil
}
