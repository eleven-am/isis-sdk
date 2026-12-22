package isis

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

type UserInfo struct {
	Subject      string
	Person       *Person
	Groups       []string
	GroupsStated bool
	claims       json.RawMessage
}

func (info UserInfo) Claims(into any) error {
	if len(info.claims) == 0 {
		return errors.New("isis: the user info has no claims")
	}
	return json.Unmarshal(info.claims, into)
}

func (app *App) UserInfo(ctx context.Context, accessToken string, expectedSubject string) (UserInfo, error) {
	if accessToken == "" || expectedSubject == "" {
		return UserInfo{}, errors.New("isis: an access token and the expected subject are required")
	}
	if app.issuer.metadata.UserInfoEndpoint == "" {
		return UserInfo{}, ErrNoUserInfo
	}
	payload, err := app.requestUserInfo(ctx, accessToken)
	if err != nil {
		return UserInfo{}, err
	}
	claims, err := app.issuer.profile.decodeClaims(payload)
	if err != nil {
		return UserInfo{}, err
	}
	if claims.Subject == "" {
		return UserInfo{}, &OAuthError{Code: "invalid_response", Description: "the UserInfo response has no sub", Status: http.StatusOK}
	}
	if claims.Subject != expectedSubject {
		return UserInfo{}, ErrSubjectMismatch
	}
	person, err := claims.profilePerson(app.issuer.profile)
	if err != nil {
		return UserInfo{}, err
	}
	return UserInfo{Subject: claims.Subject, Person: person, Groups: claims.Groups, GroupsStated: claims.GroupsStated, claims: claims.payload}, nil
}

func (app *App) requestUserInfo(ctx context.Context, accessToken string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, app.issuer.metadata.UserInfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", schemeBearer+" "+accessToken)
	request.Header.Set("Accept", "application/json")
	response, err := app.issuer.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, userInfoRefusal(response)
	}
	if mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		return nil, &OAuthError{Code: "invalid_response", Description: "the UserInfo response is not JSON", Status: response.StatusCode}
	}
	return io.ReadAll(io.LimitReader(response.Body, responseLimit))
}

func userInfoRefusal(response *http.Response) *OAuthError {
	failure := ParseChallenge(response.Header)
	if failure == nil {
		failure = &OAuthError{Code: "invalid_response", Description: "the UserInfo request was refused without a challenge"}
	}
	failure.Status = response.StatusCode
	return failure
}
