package isis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	streamReadType         = "isis-stream-read+jwt"
	streamResponseType     = "https://isis.maix.ovh/token-types/isis-stream-read"
	streamDetailsType      = "isis_stream_read"
	streamWriteScope       = "streams:write"
	streamTicketMaximum    = time.Hour
	streamNamespaceMaximum = 32
)

var (
	namespacePattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	streamComponentPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
	streamPersonPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ValidStreamNamespace reports whether slug is a canonical Streams namespace.
func ValidStreamNamespace(slug string) bool { return namespacePattern.MatchString(slug) }

// ValidStreamID reports whether id contains exactly one namespace and one canonical stream component.
func ValidStreamID(id string) bool {
	namespace, stream, found := strings.Cut(id, "/")
	return found && ValidStreamNamespace(namespace) && streamComponentPattern.MatchString(stream)
}

func validStreamPerson(person string) bool {
	return streamPersonPattern.MatchString(person) && person != "00000000-0000-0000-0000-000000000000"
}

func validStreamsOrigin(origin string) bool {
	address, err := url.Parse(origin)
	return err == nil && address.Scheme == "https" && address.Hostname() != "" &&
		address.User == nil && address.Path == "" && !address.ForceQuery && address.RawQuery == "" &&
		address.Fragment == "" && address.String() == origin
}

// IssuedStreamTicket is the service-to-reader result of a Streams ticket request.
// Value is a read ticket and must never be used as an ordinary OAuth access token.
type IssuedStreamTicket struct {
	Value   string
	Expires time.Time
}

type streamReadDetails struct {
	Type      string `json:"type"`
	StreamID  string `json:"stream_id"`
	Recipient string `json:"recipient"`
}

// StreamTicket asks Isis to grant recipient read access to streamID at the Streams resource.
// It reuses the service's configured client authentication and DPoP proof, if configured.
// The distinct result does not enter the service's ordinary OAuth token source.
func (client *ServiceClient) StreamTicket(ctx context.Context, resourceURI, streamID, recipient string) (IssuedStreamTicket, error) {
	if client.issuer.profile.isStandard() || !validStreamsOrigin(resourceURI) || !ValidStreamID(streamID) || !validStreamPerson(recipient) {
		return IssuedStreamTicket{}, errors.New("isis: Streams requires the Isis profile, an HTTPS origin, a canonical stream ID and a person ID")
	}
	details, err := json.Marshal([]streamReadDetails{{Type: streamDetailsType, StreamID: streamID, Recipient: recipient}})
	if err != nil {
		return IssuedStreamTicket{}, err
	}
	response, err := client.endpoint.post(ctx, url.Values{
		"grant_type": {grantClientCredentials}, "resource": {resourceURI}, "authorization_details": {string(details)},
	})
	if err != nil {
		return IssuedStreamTicket{}, err
	}
	if response.status != http.StatusOK {
		return IssuedStreamTicket{}, response.failure()
	}
	var decoded struct {
		AccessToken  string          `json:"access_token"`
		TokenType    string          `json:"token_type"`
		ExpiresIn    int64           `json:"expires_in"`
		RefreshToken json.RawMessage `json:"refresh_token"`
		IDToken      json.RawMessage `json:"id_token"`
	}
	if err := json.Unmarshal(response.body, &decoded); err != nil ||
		decoded.TokenType != streamResponseType || decoded.AccessToken == "" ||
		decoded.RefreshToken != nil || decoded.IDToken != nil ||
		decoded.ExpiresIn <= 0 || decoded.ExpiresIn > int64(streamTicketMaximum/time.Second) {
		return IssuedStreamTicket{}, &OAuthError{Code: "invalid_response", Description: "the Streams ticket response is invalid", Status: response.status}
	}
	return IssuedStreamTicket{Value: decoded.AccessToken, Expires: client.issuer.now().Add(time.Duration(decoded.ExpiresIn) * time.Second)}, nil
}

// StreamTicketVerifier verifies the Isis read-ticket profile using the issuer's public keys.
type StreamTicketVerifier struct {
	verifier typedVerifier
}

// StreamTickets builds a verifier for the exact HTTPS origin of the Streams resource.
func (issuer *Issuer) StreamTickets(audience string) (*StreamTicketVerifier, error) {
	if issuer.profile.isStandard() || !validStreamsOrigin(audience) {
		return nil, errors.New("isis: a Streams ticket verifier needs the Isis profile and an HTTPS origin")
	}
	return &StreamTicketVerifier{verifier: issuer.typedVerifier(audience, streamReadType)}, nil
}

// StreamReadGrant is the verified permission for one authenticated reader and stream.
type StreamReadGrant struct {
	Subject  string
	ClientID string
	StreamID string
	TokenID  string
	Expires  time.Time
}

type streamTicketClaims struct {
	jwt.Claims
	ClientID string `json:"azp"`
	StreamID string `json:"stream_id"`
	Action   string `json:"action"`
	Version  int    `json:"ver"`
}

// Verify matches a signed ticket to streamID and a separately verified human caller of the same
// issuer. The ticket is invalid at its signed expiry, without extending it by the clock leeway.
func (tickets *StreamTicketVerifier) Verify(ctx context.Context, raw string, streamID string, reader Caller) (StreamReadGrant, error) {
	verifier := tickets.verifier
	signed, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(signed.Signatures) != 1 {
		return StreamReadGrant{}, parseFailure(err)
	}
	if signed.Signatures[0].Header.KeyID == "" {
		return StreamReadGrant{}, ErrMalformed
	}
	payload, err := verifier.verify(ctx, raw)
	if err != nil {
		return StreamReadGrant{}, err
	}
	var claims streamTicketClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return StreamReadGrant{}, fmt.Errorf("%w: invalid Streams claims", ErrMalformed)
	}
	client, service := strings.CutPrefix(claims.ClientID, "svc_")
	if !service || !validStreamPerson(client) || !validStreamPerson(claims.Subject) ||
		!ValidStreamID(claims.StreamID) || claims.Action != "read" || claims.Version != 1 ||
		strings.TrimSpace(claims.ID) == "" || claims.Expiry == nil || claims.IssuedAt == nil ||
		len(claims.Audience) != 1 || claims.Audience[0] != verifier.audience {
		return StreamReadGrant{}, fmt.Errorf("%w: invalid Streams claims", ErrMalformed)
	}
	expiry := claims.Expiry.Time()
	if lifetime := expiry.Sub(claims.IssuedAt.Time()); lifetime <= 0 || lifetime > streamTicketMaximum {
		return StreamReadGrant{}, fmt.Errorf("%w: invalid Streams lifetime", ErrMalformed)
	}
	if !verifier.issuer.now().Before(expiry) {
		return StreamReadGrant{}, ErrExpired
	}
	if claims.StreamID != streamID {
		return StreamReadGrant{}, fmt.Errorf("%w: wrong stream", ErrInvalidToken)
	}
	var identity struct {
		jwt.Claims
		Kind SubjectKind `json:"subject_type"`
	}
	if !reader.isisGateVerified || reader.Subject != claims.Subject ||
		reader.Claims(&identity) != nil || identity.Kind != SubjectUser || identity.Subject != reader.Subject || identity.Issuer != verifier.issuer.url ||
		!slices.Contains(identity.Audience, verifier.audience) {
		return StreamReadGrant{}, fmt.Errorf("%w: %w", ErrInvalidToken, ErrSubjectMismatch)
	}
	return StreamReadGrant{Subject: claims.Subject, ClientID: claims.ClientID, StreamID: claims.StreamID, TokenID: claims.ID, Expires: expiry}, nil
}

func (claims callerClaims) gateNamespaces(caller Caller) ([]string, error) {
	if claims.Namespaces == nil {
		return nil, nil
	}
	var namespaces []string
	if caller.Kind != SubjectService || caller.Credential != CredentialOAuth || !caller.HasScope(streamWriteScope) ||
		caller.CredentialExpires.IsZero() || json.Unmarshal(claims.Namespaces, &namespaces) != nil ||
		len(namespaces) == 0 || len(namespaces) > streamNamespaceMaximum || !slices.IsSorted(namespaces) {
		return nil, fmt.Errorf("%w: invalid Streams namespace assertion", ErrMalformed)
	}
	for i, namespace := range namespaces {
		if !ValidStreamNamespace(namespace) || (i != 0 && namespaces[i-1] == namespace) {
			return nil, fmt.Errorf("%w: invalid Streams namespace assertion", ErrMalformed)
		}
	}
	return namespaces, nil
}
