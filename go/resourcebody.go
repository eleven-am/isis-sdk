package isis

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
)

// readResourceJSON returns the JSON body of a successful response from a
// protected resource of isis. name says which resource, for error text. Any
// other status is returned as an *OAuthError with that status: the challenge
// in WWW-Authenticate when there is one, else the OAuth error body, else the
// code invalid_response. A 200 whose content type is not JSON is also
// invalid_response.
func readResourceJSON(response *http.Response, name string) ([]byte, error) {
	if response.StatusCode != http.StatusOK {
		return nil, resourceRefusal(response, name)
	}
	if mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		return nil, &OAuthError{Code: "invalid_response", Description: fmt.Sprintf("the %s response is not JSON", name), Status: response.StatusCode}
	}
	return io.ReadAll(io.LimitReader(response.Body, responseLimit))
}

func resourceRefusal(response *http.Response, name string) *OAuthError {
	failure := ParseChallenge(response.Header)
	if failure == nil {
		failure = refusalFromBody(response, name)
	}
	failure.Status = response.StatusCode
	return failure
}

func refusalFromBody(response *http.Response, name string) *OAuthError {
	var body errorResponse
	raw, err := io.ReadAll(io.LimitReader(response.Body, responseLimit))
	if err != nil || json.Unmarshal(raw, &body) != nil || body.Code == "" {
		return &OAuthError{Code: "invalid_response", Description: fmt.Sprintf("the %s request was refused without a challenge or an OAuth error body", name)}
	}
	return &OAuthError{Code: body.Code, Description: body.Description}
}
