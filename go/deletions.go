package isis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	accountDeletionsPath  = "/api/account-deletions"
	accountDeletionsScope = "isis.account_deletions"
	builtInResourcePath   = "/mcp"
	deletionsPageSize     = 100
	uuidLength            = 36
)

// AccountDeletion records that isis deleted a person. Subject is the person's
// sub claim; every record is delivered at least once, so handlers must be
// idempotent.
type AccountDeletion struct {
	Seq       int64
	Subject   string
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
// resource that the client keeps and renews; the first call fixes the context
// the token requests run under, minus its cancellation.
//
// A 401 or 403 answer is returned as an *OAuthError carrying the challenge. A
// response that breaks the feed contract (a missing field, a seq that does not
// grow past after, a next that disagrees with the last seq, a time that is not
// RFC 3339, a subject that is not a UUID) is returned as an *OAuthError with
// the code invalid_response.
func (client *ServiceClient) DeletedAccounts(ctx context.Context, after int64) (DeletionsPage, error) {
	if after < 0 {
		return DeletionsPage{}, errors.New("isis: the deletions cursor cannot be negative")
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
// including one from handle, it returns after unchanged with that error, so
// the caller keeps its stored cursor and every deletion is delivered at least
// once; handle must be idempotent.
func (client *ServiceClient) HandleDeletedAccounts(ctx context.Context, after int64, handle func(context.Context, AccountDeletion) error) (int64, error) {
	cursor := after
	for {
		page, err := client.DeletedAccounts(ctx, cursor)
		if err != nil {
			return after, err
		}
		if len(page.Deletions) == 0 {
			return cursor, nil
		}
		for _, deletion := range page.Deletions {
			if err := handle(ctx, deletion); err != nil {
				return after, err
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
	response, err := client.deletionsClient(ctx).Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, deletionsRefusal(response)
	}
	return io.ReadAll(io.LimitReader(response.Body, responseLimit))
}

func (client *ServiceClient) deletionsClient(ctx context.Context) *http.Client {
	client.deletionsOnce.Do(func() {
		client.deletions = client.Client(context.WithoutCancel(ctx), client.issuer.url+builtInResourcePath, accountDeletionsScope)
	})
	return client.deletions
}

func deletionsRefusal(response *http.Response) *OAuthError {
	failure := ParseChallenge(response.Header)
	if failure == nil {
		var body errorResponse
		if json.NewDecoder(io.LimitReader(response.Body, responseLimit)).Decode(&body) == nil && body.Code != "" {
			failure = &OAuthError{Code: body.Code, Description: body.Description}
		} else {
			failure = &OAuthError{Code: "invalid_response", Description: "the account deletions request was refused without a challenge"}
		}
	}
	failure.Status = response.StatusCode
	return failure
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
	if !isUUID(*record.Subject) {
		return AccountDeletion{}, invalidDeletions("subject is not a UUID")
	}
	deletedAt, err := time.Parse(time.RFC3339, *record.DeletedAt)
	if err != nil {
		return AccountDeletion{}, invalidDeletions("deleted_at is not an RFC 3339 time")
	}
	return AccountDeletion{Seq: *record.Seq, Subject: *record.Subject, DeletedAt: deletedAt}, nil
}

func invalidDeletions(problem string) *OAuthError {
	return &OAuthError{Code: "invalid_response", Description: fmt.Sprintf("the account deletions %s", problem), Status: http.StatusOK}
}

func isUUID(text string) bool {
	if len(text) != uuidLength {
		return false
	}
	for position, character := range text {
		switch {
		case position == 8 || position == 13 || position == 18 || position == 23:
			if character != '-' {
				return false
			}
		case !strings.ContainsRune("0123456789abcdefABCDEF", character):
			return false
		}
	}
	return true
}
