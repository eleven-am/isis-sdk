package isis_test

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
	"github.com/eleven-am/isis-sdk/go/isistest"
)

const deletionsPath = "/api/account-deletions"

type deletionsVector struct {
	Pages []struct {
		After int64           `json:"after"`
		Body  json.RawMessage `json:"body"`
	} `json:"pages"`
	Follow struct {
		From    int64   `json:"from"`
		Handled []int64 `json:"handled"`
		Cursor  int64   `json:"cursor"`
	} `json:"follow"`
}

type feedAnswer struct {
	status      int
	challenge   string
	body        string
	contentType string
}

type feed struct {
	t        *testing.T
	service  *isis.ServiceClient
	fake     *isistest.Server
	answer   func(after int64) feedAnswer
	requests []*http.Request
}

// feedRoundTripper answers the deletions endpoint itself and sends every other
// request to the fake issuer.
type feedRoundTripper struct {
	feed *feed
	next http.RoundTripper
}

func (transport feedRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != deletionsPath {
		return transport.next.RoundTrip(request)
	}
	transport.feed.requests = append(transport.feed.requests, request)
	after, _ := strconv.ParseInt(request.URL.Query().Get("after"), 10, 64)
	answer := transport.feed.answer(after)
	recorder := httptest.NewRecorder()
	recorder.Header().Set("Content-Type", cmp.Or(answer.contentType, "application/json"))
	if answer.challenge != "" {
		recorder.Header().Set("WWW-Authenticate", answer.challenge)
	}
	recorder.WriteHeader(answer.status)
	io.WriteString(recorder, answer.body)
	return recorder.Result(), nil
}

func newFeed(t *testing.T, answer func(after int64) feedAnswer) *feed {
	t.Helper()
	return newFeedWith(t, answer, func(*isis.ServiceConfig) {})
}

func newFeedWith(t *testing.T, answer func(after int64) feedAnswer, configure func(*isis.ServiceConfig), options ...isis.Option) *feed {
	t.Helper()
	fake := isistest.NewServer(t)
	fake.RegisterClient(isistest.Client{ID: "svc", Secret: "s3cret"})
	result := &feed{t: t, fake: fake, answer: answer}
	base := fake.HTTPClient()
	client := &http.Client{Transport: feedRoundTripper{feed: result, next: base.Transport}}
	options = append([]isis.Option{isis.WithHTTPClient(client), isis.WithAllowInsecureRequests()}, options...)
	issuer, err := isis.Discover(context.Background(), fake.URL(), options...)
	if err != nil {
		t.Fatal(err)
	}
	config := isis.ServiceConfig{ClientID: "svc", Auth: isis.ClientSecret("s3cret")}
	configure(&config)
	result.service, err = issuer.Service(config)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func vectorFeed(t *testing.T) (*feed, deletionsVector) {
	t.Helper()
	vector := readDeletionsVector(t)
	return newFeed(t, func(after int64) feedAnswer {
		for _, page := range vector.Pages {
			if page.After == after {
				return feedAnswer{status: http.StatusOK, body: string(page.Body)}
			}
		}
		t.Errorf("the vector has no page after %d", after)
		return feedAnswer{status: http.StatusInternalServerError}
	}), vector
}

func TestHandleDeletedAccountsFollowsTheVector(t *testing.T) {
	feed, vector := vectorFeed(t)
	var handled []int64
	cursor, err := feed.service.HandleDeletedAccounts(t.Context(), vector.Follow.From, func(_ context.Context, deletion isis.AccountDeletion) error {
		handled = append(handled, deletion.Seq)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !equalSeqs(handled, vector.Follow.Handled) || cursor != vector.Follow.Cursor {
		t.Fatalf("handled %v with cursor %d, want %v with cursor %d", handled, cursor, vector.Follow.Handled, vector.Follow.Cursor)
	}
}

func TestDeletedAccountsDecodesRecordsAndRequestsOnePageWithOneToken(t *testing.T) {
	feed, _ := vectorFeed(t)
	page, err := feed.service.DeletedAccounts(t.Context(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := feed.service.DeletedAccounts(t.Context(), 3); err != nil {
		t.Fatal(err)
	}
	if len(page.Deletions) != 1 || page.Next != 3 {
		t.Fatalf("page %+v", page)
	}
	deletion := page.Deletions[0]
	if deletion.Seq != 3 || deletion.Subject != "0b6f5e7a-1c2d-4e3f-8a9b-0c1d2e3f4a53" || deletion.DeletedAt.Nanosecond() != 123456000 {
		t.Fatalf("deletion %+v", deletion)
	}
	query := feed.requests[0].URL.Query()
	if query.Get("after") != "2" || query.Get("limit") != "100" || !strings.HasPrefix(feed.requests[0].Header.Get("Authorization"), "Bearer ") {
		t.Fatalf("request %s with %q", feed.requests[0].URL, feed.requests[0].Header.Get("Authorization"))
	}
	tokens := feed.fake.Requests()
	if len(tokens) != 1 || tokens[0].Form.Get("resource") != feed.fake.URL()+"/mcp" || tokens[0].Form.Get("scope") != "isis.account_deletions" {
		t.Fatalf("token requests %+v", tokens)
	}
}

func TestDeletedAccountsRefusesBreaksOfTheContract(t *testing.T) {
	const subject = "0b6f5e7a-1c2d-4e3f-8a9b-0c1d2e3f4a51"
	record := func(seq, subject, at string) string {
		return `{"seq":` + seq + `,"subject":"` + subject + `","deleted_at":"` + at + `"}`
	}
	good := record("1", subject, "2026-12-01T10:00:00Z")
	cases := map[string]string{
		"not json":                 `nope`,
		"deletions missing":        `{"next":0}`,
		"deletions null":           `{"deletions":null,"next":0}`,
		"next missing":             `{"deletions":[]}`,
		"seq missing":              `{"deletions":[{"subject":"` + subject + `","deleted_at":"2026-12-01T10:00:00Z"}],"next":1}`,
		"subject missing":          `{"deletions":[{"seq":1,"deleted_at":"2026-12-01T10:00:00Z"}],"next":1}`,
		"deleted_at missing":       `{"deletions":[{"seq":1,"subject":"` + subject + `"}],"next":1}`,
		"seq not past after":       `{"deletions":[` + record("0", subject, "2026-12-01T10:00:00Z") + `],"next":0}`,
		"seq repeated":             `{"deletions":[` + good + `,` + good + `],"next":1}`,
		"seq decreasing":           `{"deletions":[` + record("2", subject, "2026-12-01T10:00:00Z") + `,` + good + `],"next":1}`,
		"seq fractional":           `{"deletions":[` + record("1.5", subject, "2026-12-01T10:00:00Z") + `],"next":1}`,
		"next not the last seq":    `{"deletions":[` + good + `],"next":5}`,
		"next moved on empty page": `{"deletions":[],"next":4}`,
		"time not RFC 3339":        `{"deletions":[` + record("1", subject, "2026-12-01 10:00:00") + `],"next":1}`,
		"subject empty":            `{"deletions":[` + record("1", "", "2026-12-01T10:00:00Z") + `],"next":1}`,
		"time with comma fraction": `{"deletions":[` + record("1", subject, "2026-12-01T10:00:00,5Z") + `],"next":1}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			feed := newFeed(t, func(int64) feedAnswer { return feedAnswer{status: http.StatusOK, body: body} })
			_, err := feed.service.DeletedAccounts(t.Context(), 0)
			var failure *isis.OAuthError
			if !errors.As(err, &failure) || failure.Code != "invalid_response" {
				t.Fatalf("body %s: got %v, want an invalid_response error", body, err)
			}
		})
	}
}

func TestDeletedAccountsMapsRefusalsToChallenges(t *testing.T) {
	cases := []struct {
		name   string
		answer feedAnswer
		code   string
		status int
	}{
		{"missing scope", feedAnswer{status: http.StatusForbidden, challenge: `Bearer error="insufficient_scope", scope="isis.account_deletions"`}, "insufficient_scope", http.StatusForbidden},
		{"bad token", feedAnswer{status: http.StatusUnauthorized, challenge: `Bearer error="invalid_token"`}, "invalid_token", http.StatusUnauthorized},
		{"server error as plain text", feedAnswer{status: http.StatusInternalServerError, body: "upstream down", contentType: "text/plain"}, "invalid_response", http.StatusInternalServerError},
		{"unauthorized without a challenge or a body", feedAnswer{status: http.StatusUnauthorized}, "invalid_response", http.StatusUnauthorized},
		{"empty error code", feedAnswer{status: http.StatusBadRequest, body: `{"error":""}`}, "invalid_response", http.StatusBadRequest},
		{"bad request", feedAnswer{status: http.StatusBadRequest, body: `{"error":"invalid_request"}`}, "invalid_request", http.StatusBadRequest},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			feed := newFeed(t, func(int64) feedAnswer { return test.answer })
			_, err := feed.service.DeletedAccounts(t.Context(), 0)
			var failure *isis.OAuthError
			if !errors.As(err, &failure) || failure.Code != test.code || failure.Status != test.status {
				t.Fatalf("got %v, want %s with status %d", err, test.code, test.status)
			}
		})
	}
}

func TestHandleDeletedAccountsKeepsTheStoredCursorWhenAHandlerFails(t *testing.T) {
	feed, _ := vectorFeed(t)
	refusal := errors.New("store unavailable")
	var handled []int64
	cursor, err := feed.service.HandleDeletedAccounts(t.Context(), 0, func(_ context.Context, deletion isis.AccountDeletion) error {
		handled = append(handled, deletion.Seq)
		if deletion.Seq == 2 {
			return refusal
		}
		return nil
	})
	if !errors.Is(err, refusal) || cursor != 0 || !equalSeqs(handled, []int64{1, 2}) {
		t.Fatalf("cursor %d, error %v, handled %v", cursor, err, handled)
	}
}

func TestHandleDeletedAccountsKeepsTheStoredCursorWhenAPageFails(t *testing.T) {
	vector := readDeletionsVector(t)
	feed := newFeed(t, func(after int64) feedAnswer {
		if after == 0 {
			return feedAnswer{status: http.StatusOK, body: string(vector.Pages[0].Body)}
		}
		return feedAnswer{status: http.StatusInternalServerError}
	})
	cursor, err := feed.service.HandleDeletedAccounts(t.Context(), 0, func(context.Context, isis.AccountDeletion) error { return nil })
	if err == nil || cursor != 0 {
		t.Fatalf("cursor %d, error %v", cursor, err)
	}
}

func readDeletionsVector(t *testing.T) deletionsVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "spec", "vectors", "v1", "account_deletions.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector deletionsVector
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

func equalSeqs(got, want []int64) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range got {
		if got[index] != want[index] {
			return false
		}
	}
	return true
}

func TestDeletedAccountsRefusesANegativeCursor(t *testing.T) {
	feed, _ := vectorFeed(t)
	if _, err := feed.service.DeletedAccounts(t.Context(), -1); err == nil {
		t.Fatal("a negative cursor was accepted")
	}
	if len(feed.requests) != 0 {
		t.Fatalf("a negative cursor was sent: %d requests", len(feed.requests))
	}
}

func TestDeletedAccountsRefusesAResponseThatIsNotJSON(t *testing.T) {
	feed := newFeed(t, func(int64) feedAnswer {
		return feedAnswer{status: http.StatusOK, body: `{"deletions":[],"next":0}`, contentType: "text/html"}
	})
	_, err := feed.service.DeletedAccounts(t.Context(), 0)
	var failure *isis.OAuthError
	if !errors.As(err, &failure) || failure.Code != "invalid_response" {
		t.Fatalf("got %v, want an invalid_response error", err)
	}
}

func TestDeletedAccountsReadsATimeWithANumericOffset(t *testing.T) {
	feed := newFeed(t, func(int64) feedAnswer {
		return feedAnswer{status: http.StatusOK, body: `{"deletions":[{"seq":1,"subject":"person-1","deleted_at":"2026-12-01T12:00:00+02:00"}],"next":1}`}
	})
	page, err := feed.service.DeletedAccounts(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if got := page.Deletions[0].DeletedAt; !got.Equal(want) || page.Deletions[0].Subject != "person-1" {
		t.Fatalf("got %+v, want %s", page.Deletions[0], want)
	}
}

func TestDeletedAccountsSendsADPoPProofBoundToTheToken(t *testing.T) {
	feed := newFeedWith(t, func(int64) feedAnswer {
		return feedAnswer{status: http.StatusOK, body: `{"deletions":[],"next":0}`}
	}, func(config *isis.ServiceConfig) { config.DPoPKey = ecKey(t) })
	if _, err := feed.service.DeletedAccounts(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	request := feed.requests[0]
	scheme, token, _ := strings.Cut(request.Header.Get("Authorization"), " ")
	proof, err := isistest.ProofOf(request)
	if err != nil {
		t.Fatal(err)
	}
	if scheme != "DPoP" || proof.Method != http.MethodGet || !strings.HasSuffix(proof.URL, deletionsPath) || proof.AccessTokenHash != isistest.AccessTokenHash(token) {
		t.Fatalf("authorization %q with proof %+v", request.Header.Get("Authorization"), proof)
	}
}

func TestDeletedAccountsRenewsTheTokenAfterExpiryForALaterCaller(t *testing.T) {
	clock := newManualClock()
	feed := newFeedWith(t, func(int64) feedAnswer {
		return feedAnswer{status: http.StatusOK, body: `{"deletions":[],"next":0}`}
	}, func(*isis.ServiceConfig) {}, isis.WithClock(clock.Now))
	first, cancel := context.WithCancel(t.Context())
	for range 2 {
		if _, err := feed.service.DeletedAccounts(first, 0); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	if tokens := len(feed.fake.Requests()); tokens != 1 {
		t.Fatalf("two calls before expiry made %d token requests, want 1", tokens)
	}
	clock.Advance(2 * time.Hour)
	if _, err := feed.service.DeletedAccounts(t.Context(), 0); err != nil {
		t.Fatal(err)
	}
	if tokens := len(feed.fake.Requests()); tokens != 2 {
		t.Fatalf("expected a renewal after expiry, saw %d token requests in all", tokens)
	}
}

func TestHandleDeletedAccountsReturnsZeroWithAnError(t *testing.T) {
	feed := newFeed(t, func(int64) feedAnswer {
		return feedAnswer{status: http.StatusOK, body: `{"deletions":[{"seq":6,"subject":"person-6","deleted_at":"2026-12-01T10:00:00Z"}],"next":6}`}
	})
	refusal := errors.New("store unavailable")
	cursor, err := feed.service.HandleDeletedAccounts(t.Context(), 5, func(context.Context, isis.AccountDeletion) error { return refusal })
	if !errors.Is(err, refusal) || cursor != 0 {
		t.Fatalf("cursor %d, error %v, want 0 and the handler's error", cursor, err)
	}
}
