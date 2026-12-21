package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"

	isis "github.com/eleven-am/isis-sdk/go"
)

func main() {
	issuer, err := isis.Discover(context.Background(), os.Getenv("ISIS_ISSUER"))
	if err != nil {
		log.Fatal(err)
	}
	stateKey, err := decodeStateKey(os.Getenv("APP_STATE_KEY"))
	if err != nil {
		log.Fatal(err)
	}
	app, err := issuer.App(isis.AppConfig{
		ClientID:    os.Getenv("APP_CLIENT_ID"),
		Auth:        isis.ClientSecret(os.Getenv("APP_CLIENT_SECRET")),
		RedirectURL: os.Getenv("APP_PUBLIC_ORIGIN") + "/callback",
		Scopes:      []string{"profile", "email", "offline_access"},
		StateKey:    stateKey,
	})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(response http.ResponseWriter, request *http.Request) {
		if err := app.SignIn(response, request, isis.SignIn{ReturnTo: "/"}); err != nil {
			http.Error(response, err.Error(), http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/callback", func(response http.ResponseWriter, request *http.Request) {
		signedIn, err := app.Complete(response, request)
		if err != nil {
			http.Error(response, "sign-in failed", http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(response, "signed in as %s (session %s)\n", signedIn.Caller.Subject, signedIn.SessionID)
		if person := signedIn.Caller.Person; person != nil {
			fmt.Fprintf(response, "email %s\n", person.Email)
		}
	})
	mux.Handle("/backchannel-logout", app.BackChannelLogout(func(ctx context.Context, notice isis.LogoutNotice) error {
		log.Printf("end sessions for subject=%s sid=%s", notice.Subject, notice.SessionID)
		return nil
	}))
	log.Fatal(http.ListenAndServe(":8080", mux))
}

func decodeStateKey(encoded string) ([32]byte, error) {
	var key [32]byte
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return key, fmt.Errorf("APP_STATE_KEY must be base64: %w", err)
	}
	if len(decoded) != len(key) {
		return key, errors.New("APP_STATE_KEY must decode to exactly 32 bytes")
	}
	return [32]byte(decoded), nil
}
