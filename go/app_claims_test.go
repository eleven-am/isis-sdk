package isis_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	isis "github.com/eleven-am/isis-sdk/go"
)

type idTokenSwap struct {
	idToken func() string
}

func (swap *idTokenSwap) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := http.DefaultTransport.RoundTrip(request)
	if err != nil || swap.idToken == nil || request.URL.Path != "/oauth2/token" {
		return response, err
	}
	defer response.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return nil, err
	}
	body["id_token"] = swap.idToken()
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	response.Body, response.ContentLength = io.NopCloser(bytes.NewReader(encoded)), int64(len(encoded))
	response.Header.Del("Content-Length")
	return response, nil
}

func TestCompleteEnforcesTheRequestedMaxAgeAndACR(t *testing.T) {
	swap := &idTokenSwap{}
	w := newAppWorld(t, isis.WithHTTPClient(&http.Client{Transport: swap}))
	now := time.Now()
	cases := map[string]struct {
		signIn isis.SignIn
		claims map[string]any
		want   error
	}{
		"recent authentication":     {isis.SignIn{MaxAge: 5 * time.Minute}, map[string]any{"auth_time": now.Add(-100 * time.Second).Unix()}, nil},
		"stale authentication":      {isis.SignIn{MaxAge: 5 * time.Minute}, map[string]any{"auth_time": now.Add(-400 * time.Second).Unix()}, isis.ErrStaleAuthentication},
		"auth_time missing":         {isis.SignIn{MaxAge: 5 * time.Minute}, nil, isis.ErrMalformed},
		"acr in the list":           {isis.SignIn{ACRValues: []string{"phr", "mfa"}}, map[string]any{"acr": "mfa"}, nil},
		"acr outside the list":      {isis.SignIn{ACRValues: []string{"phr", "mfa"}}, map[string]any{"acr": "pwd"}, isis.ErrUnmetACR},
		"acr missing":               {isis.SignIn{ACRValues: []string{"phr"}}, nil, isis.ErrUnmetACR},
		"neither max_age nor acr":   {isis.SignIn{}, nil, nil},
		"unrequested old auth_time": {isis.SignIn{}, map[string]any{"auth_time": now.Add(-time.Hour).Unix()}, nil},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			location, cookie := w.startSignIn(t, test.signIn)
			parsed, err := url.Parse(location)
			if err != nil {
				t.Fatal(err)
			}
			claims := map[string]any{"sub": "user-1", "sid": "sid-1", "nonce": parsed.Query().Get("nonce")}
			for claim, value := range test.claims {
				claims[claim] = value
			}
			target := w.fake.Authorize(location, ada)
			swap.idToken = func() string { return w.fake.StandardIDToken("web", claims) }
			_, err = w.complete(t, target, cookie)
			if test.want == nil && err != nil {
				t.Fatal(err)
			}
			if test.want != nil && (!errors.Is(err, test.want) || !errors.Is(err, isis.ErrInvalidToken)) {
				t.Fatalf("expected %v, got %v", test.want, err)
			}
		})
	}
}

func TestStandardSignInDoesNotTakeScpFromTheIDToken(t *testing.T) {
	profile, err := isis.Standard(isis.StandardProfile{AccessTokenTypes: []string{"at+jwt"}})
	if err != nil {
		t.Fatal(err)
	}
	swap := &idTokenSwap{}
	w := newAppWorld(t, isis.WithProfile(profile), isis.WithHTTPClient(&http.Client{Transport: swap}))
	location, cookie := w.startSignIn(t, isis.SignIn{})
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"sub": "user-1", "nonce": parsed.Query().Get("nonce"), "scp": []string{"admin"}}
	target := w.fake.Authorize(location, ada)
	swap.idToken = func() string { return w.fake.StandardIDToken("web", claims) }
	signedIn, err := w.complete(t, target, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if len(signedIn.Caller.Scopes) != 0 {
		t.Fatalf("Caller.Scopes holds %v from the id token", signedIn.Caller.Scopes)
	}
}

func TestSignInReadsTheAuthenticationMethodReferencesOfTheIDToken(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	login := ada
	login.AMR = []string{isis.AMRPassword, isis.AMROneTimePassword, isis.AMRMultiFactor}
	signedIn, err := w.complete(t, w.fake.Authorize(location, login), cookie)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"pwd", "otp", "mfa"}; !slices.Equal(signedIn.Caller.AMR, want) {
		t.Fatalf("Caller.AMR = %v, want %v", signedIn.Caller.AMR, want)
	}
}

func TestSignInWithoutAMRLeavesItNil(t *testing.T) {
	w := newAppWorld(t)
	location, cookie := w.startSignIn(t, isis.SignIn{})
	signedIn, err := w.complete(t, w.fake.Authorize(location, ada), cookie)
	if err != nil {
		t.Fatal(err)
	}
	if signedIn.Caller.AMR != nil {
		t.Fatalf("Caller.AMR = %v, want nil", signedIn.Caller.AMR)
	}
}
