package isis

import (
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
	defaultStandardAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.EdDSA}
)

type profileKind int

const (
	kindIsis profileKind = iota + 1
	kindStandard
)

type Profile struct {
	kind            profileKind
	algorithms      []jose.SignatureAlgorithm
	accessTokenType string
	assertionType   string
	assertionHeader string
	groupsPath      []string
}

func ProfileIsis() Profile {
	return Profile{
		kind:            kindIsis,
		algorithms:      []jose.SignatureAlgorithm{profileIsisAlgorithm},
		accessTokenType: typeAccessToken,
		assertionType:   typeAssertion,
		assertionHeader: isisAssertionHeader,
		groupsPath:      []string{defaultGroupsClaim},
	}
}

type StandardProfile struct {
	Algorithms      []string
	AccessTokenType string
	AssertionType   string
	AssertionHeader string
	GroupsClaim     []string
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
	switch {
	case config.AccessTokenType == "":
		return Profile{}, errors.New("isis: the standard profile needs an AccessTokenType, such as at+jwt or JWT")
	case (config.AssertionType == "") != (config.AssertionHeader == ""):
		return Profile{}, errors.New("isis: AssertionType and AssertionHeader must be set together")
	}
	return Profile{
		kind:            kindStandard,
		algorithms:      algorithms,
		accessTokenType: config.AccessTokenType,
		assertionType:   config.AssertionType,
		assertionHeader: config.AssertionHeader,
		groupsPath:      groupsPath,
	}, nil
}

func standardAlgorithms(names []string) ([]jose.SignatureAlgorithm, error) {
	switch {
	case names == nil:
		return slices.Clone(defaultStandardAlgorithms), nil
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

func (profile Profile) algorithmNames() []string {
	names := make([]string, len(profile.algorithms))
	for position, algorithm := range profile.algorithms {
		names[position] = string(algorithm)
	}
	return names
}

func (profile Profile) matchesType(expected string, headers map[jose.HeaderKey]any) bool {
	declared, present := headers[jose.HeaderType]
	text, isText := declared.(string)
	switch {
	case !profile.isStandard():
		return isText && text == expected
	case mediaType(expected) == mediaType(typeJWT) && !present:
		return true
	}
	return isText && mediaType(text) == mediaType(expected)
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
	return canonicalOrigin(audience)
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
