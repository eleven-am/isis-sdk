package isis_test

import (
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
	status    int
	challenge string
	body      string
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
	if answer.challenge != "" {
		recorder.Header().Set("WWW-Authenticate", answer.challenge)
	}
	recorder.WriteHeader(answer.status)
	io.WriteString(recorder, answer.body)
	return recorder.Result(), nil
}

func newFeed(t *testing.T, answer func(after int64) feedAnswer) *feed {
	t.Helper()
	fake := isistest.NewServer(t)
	fake.RegisterClient(isistest.Client{ID: "svc", Secret: "s3cret"})
	result := &feed{t: t, fake: fake, answer: answer}
	base := fake.HTTPClient()
	client := &http.Client{Transport: feedRoundTripper{feed: result, next: base.Transport}}
	issuer, err := isis.Discover(context.Background(), fake.URL(), isis.WithHTTPClient(client), isis.WithAllowInsecureRequests())
	if err != nil {
		t.Fatal(err)
	}
	result.service, err = issuer.Service(isis.ServiceConfig{ClientID: "svc", Auth: isis.ClientSecret("s3cret")})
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
		"subject not a UUID":       `{"deletions":[` + record("1", "person-1", "2026-12-01T10:00:00Z") + `],"next":1}`,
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
		{"missing scope", feedAnswer{http.StatusForbidden, `Bearer error="insufficient_scope", scope="isis.account_deletions"`, ""}, "insufficient_scope", http.StatusForbidden},
		{"bad token", feedAnswer{http.StatusUnauthorized, `Bearer error="invalid_token"`, ""}, "invalid_token", http.StatusUnauthorized},
		{"bad request", feedAnswer{http.StatusBadRequest, "", `{"error":"invalid_request"}`}, "invalid_request", http.StatusBadRequest},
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
