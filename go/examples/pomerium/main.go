package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	isis "github.com/eleven-am/isis-sdk/go"
)

func main() {
	profile, err := isis.Standard(isis.StandardProfile{
		Algorithms:       []string{"ES256"},
		AccessTokenTypes: []string{"JWT"},
		AssertionType:    "JWT",
		AssertionHeader:  "X-Pomerium-Jwt-Assertion",
	})
	if err != nil {
		log.Fatal(err)
	}
	route := os.Getenv("POMERIUM_ROUTE_HOST")
	issuer, err := isis.NewIssuer(isis.IssuerMetadata{
		Issuer:  route,
		JWKSURI: "https://" + route + "/.well-known/pomerium/jwks.json",
	}, isis.WithProfile(profile))
	if err != nil {
		log.Fatal(err)
	}
	gate, err := issuer.Gate(route)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(response http.ResponseWriter, request *http.Request) {
		caller, _ := isis.CallerFrom(request.Context())
		fmt.Fprintf(response, "hello %s (%s)\n", caller.Subject, caller.Kind)
	})
	log.Fatal(http.ListenAndServe(":8080", gate.Middleware(mux)))
}
