package isis_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
)

const streamsOrigin = "https://streams.maix.ovh"
const streamRecipient = "c3b4ced8-ecdc-4dec-8929-b04a951214dc"
const streamPublisher = "svc_c3b4ced8-ecdc-4dec-8929-b04a951214dd"
const streamReadType = "isis-stream-read+jwt"

func TestStreamReadTicketBindsTheAuthenticatedPersonAndExactStream(t *testing.T) {
	w := newWorld(t)
	tickets, err := w.issuer.StreamTickets(streamsOrigin)
	if err != nil {
		t.Fatal(err)
	}
	gate := gateOf(t, w.issuer, streamsOrigin)
	reader, err := gate.Verify(boundRequest(http.MethodGet, streamsOrigin+"/live", w.fake.AssertionBoundTo(
		streamsOrigin, isis.Caller{Subject: streamRecipient, Kind: isis.SubjectUser, Credential: isis.CredentialSession}, http.MethodGet, streamsOrigin+"/live",
	)))
	if err != nil {
		t.Fatal(err)
	}
	fields := w.fake.StandardClaims(streamsOrigin, 15*time.Minute)
	fields["sub"], fields["azp"], fields["stream_id"], fields["action"], fields["ver"] = streamRecipient, streamPublisher, "readable/feed", "read", 1
	fields["jti"] = "read-ticket-id"

	raw := w.fake.Sign(streamReadType, fields)
	grant, err := tickets.Verify(t.Context(), raw, "readable/feed", reader)
	if err != nil || grant.Subject != streamRecipient || grant.ClientID != streamPublisher || grant.StreamID != "readable/feed" || grant.TokenID != "read-ticket-id" || grant.Expires.IsZero() {
		t.Fatalf("grant = %+v, error = %v, want the exact signed read grant", grant, err)
	}
	if _, err := tickets.Verify(t.Context(), raw, "readable/other", reader); !errors.Is(err, isis.ErrInvalidToken) {
		t.Fatalf("wrong stream returned %v, want ErrInvalidToken", err)
	}
	other := reader
	other.Subject = "c3b4ced8-ecdc-4dec-8929-b04a951214de"
	if _, err := tickets.Verify(t.Context(), raw, "readable/feed", other); !errors.Is(err, isis.ErrSubjectMismatch) {
		t.Fatalf("other person returned %v, want ErrSubjectMismatch", err)
	}
	const anotherAudience = "https://other.example.test"
	wrongGate := gateOf(t, w.issuer, anotherAudience)
	wrongReader, err := wrongGate.Verify(boundRequest(http.MethodGet, anotherAudience+"/live", w.fake.AssertionBoundTo(
		anotherAudience, isis.Caller{Subject: streamRecipient, Kind: isis.SubjectUser, Credential: isis.CredentialSession}, http.MethodGet, anotherAudience+"/live",
	)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tickets.Verify(t.Context(), raw, "readable/feed", wrongReader); !errors.Is(err, isis.ErrSubjectMismatch) {
		t.Fatalf("reader authenticated for another audience returned %v, want ErrSubjectMismatch", err)
	}
	if _, err := tickets.Verify(t.Context(), w.fake.Sign("at+jwt", fields), "readable/feed", reader); !errors.Is(err, isis.ErrWrongType) {
		t.Fatalf("ordinary access token returned %v, want ErrWrongType", err)
	}
	serviceReader, err := gate.Verify(boundRequest(http.MethodGet, streamsOrigin+"/service", w.fake.AssertionBoundTo(
		streamsOrigin, isis.Caller{Subject: streamRecipient, Kind: isis.SubjectService, Credential: isis.CredentialOAuth}, http.MethodGet, streamsOrigin+"/service",
	)))
	if err != nil {
		t.Fatal(err)
	}
	serviceReader.Kind = isis.SubjectUser
	if _, err := tickets.Verify(t.Context(), raw, "readable/feed", serviceReader); !errors.Is(err, isis.ErrSubjectMismatch) {
		t.Fatalf("service reader returned %v, want ErrSubjectMismatch", err)
	}
	if _, err := gate.Verify(boundRequest(http.MethodGet, streamsOrigin+"/live", raw)); !errors.Is(err, isis.ErrWrongType) {
		t.Fatalf("ticket as a gate assertion returned %v, want ErrWrongType", err)
	}
	standard := mustStandard(t, isis.StandardProfile{
		AssertionType: "JWT", AssertionHeader: "X-Isis-Assertion",
	})
	standardIssuer, err := isis.Discover(t.Context(), w.fake.URL(),
		isis.WithAllowInsecureRequests(), isis.WithHTTPClient(w.fake.HTTPClient()), isis.WithProfile(standard))
	if err != nil {
		t.Fatal(err)
	}
	unboundClaims := w.fake.StandardClaims(streamsOrigin, time.Minute)
	unboundClaims["sub"], unboundClaims["subject_type"] = streamRecipient, "user"
	unboundReader, err := gateOf(t, standardIssuer, streamsOrigin).Verify(
		boundRequest(http.MethodGet, streamsOrigin+"/live", w.fake.Sign("JWT", unboundClaims)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tickets.Verify(t.Context(), raw, "readable/feed", unboundReader); !errors.Is(err, isis.ErrSubjectMismatch) {
		t.Fatalf("unbound standard reader returned %v, want ErrSubjectMismatch", err)
	}
	resource, err := w.issuer.Resource(isis.ResourceConfig{URI: streamsOrigin})
	if err != nil {
		t.Fatal(err)
	}
	request := boundRequest(http.MethodGet, streamsOrigin+"/live", raw)
	request.Header.Set("Authorization", "Bearer "+raw)
	if _, err := resource.Verify(request); !errors.Is(err, isis.ErrWrongType) {
		t.Fatalf("Resource accepted the ticket or returned %v, want ErrWrongType", err)
	}
}

func TestGateExposesSignedServiceNamespacesAndCredentialDeadline(t *testing.T) {
	w := newWorld(t)
	gate := gateOf(t, w.issuer, streamsOrigin)
	claims := w.fake.StandardClaims(streamsOrigin, time.Minute)
	claims["htm"], claims["htu"], claims["jti"] = http.MethodPost, streamsOrigin+"/write", "service-write"
	claims["sub"], claims["subject_type"], claims["credential"] = streamPublisher[4:], "service", "oauth"
	claims["groups"], claims["scope"], claims["isis_namespaces"] = []string{}, "streams:write", []string{"readable"}
	claims["credential_exp"] = time.Now().Add(4 * time.Minute).Unix()
	request := boundRequest(http.MethodPost, streamsOrigin+"/write", w.fake.Sign("isis-assertion+jwt", claims))

	caller, err := gate.Verify(request)
	if err != nil || len(caller.Namespaces) != 1 || caller.Namespaces[0] != "readable" || caller.CredentialExpires.Unix() != claims["credential_exp"] {
		t.Fatalf("verified namespaces = %v deadline = %v error = %v", caller.Namespaces, caller.CredentialExpires, err)
	}
}

func TestStreamReadTicketSpec(t *testing.T) {
	raw, err := os.ReadFile("../spec/vectors/v1/streams_tickets.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Audience        string
		ReaderAssertion string `json:"reader_assertion"`
		Cases           []struct {
			Name, Token, Failure string
			StreamID             string    `json:"stream_id"`
			VerifyAt             time.Time `json:"verify_at"`
		}
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	failures := map[string]error{
		"": nil, "wrong_typ": isis.ErrWrongType, "wrong_aud": isis.ErrAudience,
		"wrong_stream": isis.ErrInvalidToken, "expired": isis.ErrExpired,
		"malformed": isis.ErrMalformed, "wrong_subject": isis.ErrSubjectMismatch,
		"not_yet_valid": isis.ErrNotYetValid,
	}
	for _, vector := range vectors.Cases {
		t.Run(vector.Name, func(t *testing.T) {
			clock := func() time.Time { return vector.VerifyAt }
			issuer := vectorIssuerAt(t, vector.VerifyAt, isis.WithReplayStore(isis.NewCappedReplayStore(1, clock)))
			reader, err := gateOf(t, issuer, vectors.Audience).Verify(
				boundRequest(http.MethodGet, vectors.Audience+"/sse", vectors.ReaderAssertion),
			)
			if err != nil {
				t.Fatal(err)
			}
			tickets, err := issuer.StreamTickets(vectors.Audience)
			if err != nil {
				t.Fatal(err)
			}
			got, err := tickets.Verify(t.Context(), vector.Token, vector.StreamID, reader)
			want, known := failures[vector.Failure]
			if !known || !errors.Is(err, want) {
				t.Fatalf("ticket verification error = %v, want %v (%s)", err, want, vector.Failure)
			}
			if want == nil && (got.StreamID != vector.StreamID || got.Subject != reader.Subject) {
				t.Fatalf("grant = %+v, want stream %q and reader %q", got, vector.StreamID, reader.Subject)
			}
		})
	}
}

func TestStreamIdentifierSpec(t *testing.T) {
	raw, err := os.ReadFile("../spec/vectors/v1/streams_ids.json")
	if err != nil {
		t.Fatal(err)
	}
	type cases struct{ Valid, Invalid []string }
	var vectors struct {
		Namespace cases `json:"namespace"`
		StreamID  cases `json:"stream_id"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for name, group := range map[string]struct {
		cases
		validate func(string) bool
	}{
		"namespace": {vectors.Namespace, isis.ValidStreamNamespace},
		"stream_id": {vectors.StreamID, isis.ValidStreamID},
	} {
		t.Run(name, func(t *testing.T) {
			for _, value := range group.Valid {
				if !group.validate(value) {
					t.Errorf("refused canonical value %q", value)
				}
			}
			for _, value := range group.Invalid {
				if group.validate(value) {
					t.Errorf("accepted noncanonical value %q", value)
				}
			}
		})
	}
}

type streamTokenTransport struct {
	t         *testing.T
	tokenType string
	extra     string
}

func (transport streamTokenTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.t.Helper()
	if err := request.ParseForm(); err != nil {
		transport.t.Fatal(err)
	}
	if request.Form.Has("authorization_details") {
		if request.Form.Get("grant_type") != "client_credentials" || request.Form.Get("resource") != streamsOrigin ||
			request.Form.Get("authorization_details") != `[{"type":"isis_stream_read","stream_id":"readable/feed","recipient":"`+streamRecipient+`"}]` {
			transport.t.Fatalf("unexpected Streams request %v", request.Form)
		}
		if _, _, ok := request.BasicAuth(); !ok {
			transport.t.Fatal("no service authentication")
		}
	}
	body := `{"access_token":"read-ticket","expires_in":900,"token_type":"` + transport.tokenType + `"` + transport.extra + `}`
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: request}, nil
}

func TestServiceRequestUsesASeparateStreamsResult(t *testing.T) {
	for _, test := range []struct {
		name, responseType, extra string
		wantTicket                bool
	}{
		{"custom response", "https://isis.maix.ovh/token-types/isis-stream-read", "", true},
		{"ordinary bearer response", "Bearer", "", false},
		{"empty refresh", "https://isis.maix.ovh/token-types/isis-stream-read", `,"refresh_token":""`, false},
		{"null refresh", "https://isis.maix.ovh/token-types/isis-stream-read", `,"refresh_token":null`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			issuer, err := isis.NewIssuer(isis.IssuerMetadata{
				Issuer: "https://auth.example.test", JWKSURI: "https://auth.example.test/jwks", TokenEndpoint: "https://auth.example.test/token",
			}, isis.WithHTTPClient(&http.Client{Transport: streamTokenTransport{t: t, tokenType: test.responseType, extra: test.extra}}))
			if err != nil {
				t.Fatal(err)
			}
			service, err := issuer.Service(isis.ServiceConfig{ClientID: streamPublisher, Auth: isis.ClientSecret("fixture")})
			if err != nil {
				t.Fatal(err)
			}
			ticket, err := service.StreamTicket(t.Context(), streamsOrigin, "readable/feed", streamRecipient)
			if test.wantTicket {
				if err != nil || ticket.Value != "read-ticket" || ticket.Expires.IsZero() {
					t.Fatalf("ticket = %+v, error = %v", ticket, err)
				}
				if _, err := service.TokenSource(t.Context(), streamsOrigin).Token(); err == nil {
					t.Fatal("ordinary token source accepted a Streams ticket")
				}
			} else if err == nil {
				t.Fatal("Streams request accepted a response outside the ticket profile")
			}
		})
	}
}

func TestGateRefusesInvalidSignedStreamNamespaces(t *testing.T) {
	w := newWorld(t)
	gate := gateOf(t, w.issuer, streamsOrigin)
	tooMany := make([]string, 33)
	for index := range tooMany {
		tooMany[index] = fmt.Sprintf("namespace-%02d", index)
	}
	for _, test := range []struct {
		name, kind, scope string
		expiry            int64
		namespaces        any
	}{
		{"unsorted", "service", "streams:write", 1, []string{"zeta", "alpha"}},
		{"duplicate", "service", "streams:write", 1, []string{"alpha", "alpha"}},
		{"over capacity", "service", "streams:write", 1, tooMany},
		{"invalid slug", "service", "streams:write", 1, []string{"Alpha"}},
		{"non-service", "user", "streams:write", 1, []string{"alpha"}},
		{"missing scope", "service", "read", 1, []string{"alpha"}},
		{"unknown expiry", "service", "streams:write", 0, []string{"alpha"}},
		{"wrong JSON type", "service", "streams:write", 1, "alpha"},
		{"empty list", "service", "streams:write", 1, []string{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			target := streamsOrigin + "/write"
			claims := w.fake.StandardClaims(streamsOrigin, time.Minute)
			claims["htm"], claims["htu"], claims["jti"] = http.MethodPost, target, test.name
			claims["sub"], claims["subject_type"], claims["credential"] = streamRecipient, test.kind, "oauth"
			claims["groups"], claims["scope"], claims["isis_namespaces"] = []string{}, test.scope, test.namespaces
			claims["credential_exp"] = test.expiry * time.Now().Add(time.Minute).Unix()
			request := boundRequest(http.MethodPost, target, w.fake.Sign("isis-assertion+jwt", claims))
			if _, err := gate.Verify(request); !errors.Is(err, isis.ErrMalformed) {
				t.Fatalf("namespace assertion error = %v, want ErrMalformed", err)
			}
		})
	}
}
