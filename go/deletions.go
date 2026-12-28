package isis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var errNegativeCursor = errors.New("isis: the deletions cursor cannot be negative")

const (
	accountDeletionsPath  = "/api/account-deletions"
	accountDeletionsScope = "isis.account_deletions"
	builtInResourcePath   = "/mcp"
	deletionsPageSize     = 100
)

// AccountDeletion records that isis deleted a person. Every record is
// delivered at least once, so handlers must be idempotent.
type AccountDeletion struct {
	// Seq orders deletions in the feed; it is the cursor value after this record.
	Seq int64
	// Subject is the sub claim the deleted person had; isis states it as an
	// opaque non-empty string.
	Subject string
	// DeletedAt is when isis deleted the person, as RFC 3339 states it with an
	// offset or Z.
	DeletedAt time.Time
}

// DeletionsPage is one page of the account deletions feed. Next is the cursor
// to pass as the after argument of the following request; it equals that
// request's after value when Deletions is empty.
type DeletionsPage struct {
	Deletions []AccountDeletion
	Next      int64
}

// DeletedAccounts fetches the page of account deletions whose seq is greater
// than after (0 reads from the start). The service account needs the
// isis.account_deletions grant in isis. It uses a token for the built-in isis
// resource that the client keeps and renews. The token requests do not run
// under ctx; only a Timeout on the issuer's http.Client bounds them, and the
// default client has one of 10 seconds.
//
// A refusal is returned as an *OAuthError with the response status: the
// challenge when there is one, else the OAuth error body, else the code
// invalid_response. A response that breaks the feed contract (not JSON, a
// missing field, an empty subject, a seq that does not grow past after, a next
// that disagrees with the last seq, a time that is not RFC 3339) is returned
// as an *OAuthError with the code invalid_response. Go reads the time with the
// standard parser, which accepts only an uppercase T and Z; the Rust and
// TypeScript SDKs also accept lowercase. A negative after is an
// error that is not an *OAuthError.
func (client *ServiceClient) DeletedAccounts(ctx context.Context, after int64) (DeletionsPage, error) {
	if after < 0 {
		return DeletionsPage{}, errNegativeCursor
	}
	body, err := client.requestDeletions(ctx, after)
	if err != nil {
		return DeletionsPage{}, err
	}
	return decodeDeletionsPage(body, after)
}

// HandleDeletedAccounts reads the feed from after until an empty page, calling
// handle once per deletion in seq order, and returns the cursor to store: the
// seq of the last deletion handled, or after when there was none. On any error,
// including one from handle, it returns 0 and that error: ignore the cursor
// then and keep the stored one, so every deletion is delivered at least once.
// handle must be idempotent, and a record it cannot process should be set
// aside for later rather than failed forever, because one failing record
// blocks every record after it.
func (client *ServiceClient) HandleDeletedAccounts(ctx context.Context, after int64, handle func(context.Context, AccountDeletion) error) (int64, error) {
	cursor := after
	for {
		page, err := client.DeletedAccounts(ctx, cursor)
		if err != nil {
			return 0, err
		}
		if len(page.Deletions) == 0 {
			return cursor, nil
		}
		for _, deletion := range page.Deletions {
			if err := handle(ctx, deletion); err != nil {
				return 0, err
			}
		}
		cursor = page.Next
	}
}

func (client *ServiceClient) requestDeletions(ctx context.Context, after int64) ([]byte, error) {
	query := url.Values{"after": {strconv.FormatInt(after, 10)}, "limit": {strconv.Itoa(deletionsPageSize)}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, client.issuer.url+accountDeletionsPath+"?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.deletions.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	return readResourceJSON(response, "account deletions")
}

type deletionsBody struct {
	Deletions *[]deletionRecord `json:"deletions"`
	Next      *int64            `json:"next"`
}

type deletionRecord struct {
	Seq       *int64  `json:"seq"`
	Subject   *string `json:"subject"`
	DeletedAt *string `json:"deleted_at"`
}

func decodeDeletionsPage(raw []byte, after int64) (DeletionsPage, error) {
	var body deletionsBody
	if err := json.Unmarshal(raw, &body); err != nil {
		return DeletionsPage{}, invalidDeletions("the response is not the expected JSON")
	}
	if body.Deletions == nil || body.Next == nil {
		return DeletionsPage{}, invalidDeletions("the response lacks deletions or next")
	}
	page := DeletionsPage{Deletions: make([]AccountDeletion, 0, len(*body.Deletions)), Next: after}
	for _, record := range *body.Deletions {
		deletion, err := record.parse(page.Next)
		if err != nil {
			return DeletionsPage{}, err
		}
		page.Deletions = append(page.Deletions, deletion)
		page.Next = deletion.Seq
	}
	if *body.Next != page.Next {
		return DeletionsPage{}, invalidDeletions("next is not the last seq, or after for an empty page")
	}
	return page, nil
}

func (record deletionRecord) parse(previous int64) (AccountDeletion, error) {
	if record.Seq == nil || record.Subject == nil || record.DeletedAt == nil {
		return AccountDeletion{}, invalidDeletions("a deletion lacks seq, subject or deleted_at")
	}
	if *record.Seq <= previous {
		return AccountDeletion{}, invalidDeletions("seq does not increase past the cursor")
	}
	if *record.Subject == "" {
		return AccountDeletion{}, invalidDeletions("subject is empty")
	}
	deletedAt, err := time.Parse(time.RFC3339, *record.DeletedAt)
	if err != nil || strings.Contains(*record.DeletedAt, ",") {
		return AccountDeletion{}, invalidDeletions("deleted_at is not an RFC 3339 time")
	}
	return AccountDeletion{Seq: *record.Seq, Subject: *record.Subject, DeletedAt: deletedAt}, nil
}

func invalidDeletions(problem string) *OAuthError {
	return &OAuthError{Code: "invalid_response", Description: fmt.Sprintf("the account deletions %s", problem), Status: http.StatusOK}
}
