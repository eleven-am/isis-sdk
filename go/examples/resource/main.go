package main

import (
	"context"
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
	resource, err := issuer.Resource(isis.ResourceConfig{
		URI: os.Getenv("RESOURCE_URI"),
		Introspection: &isis.Introspection{
			ClientID: os.Getenv("INTROSPECTION_CLIENT_ID"),
			Auth:     isis.ClientSecret(os.Getenv("INTROSPECTION_CLIENT_SECRET")),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	things := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		caller, _ := isis.CallerFrom(request.Context())
		fmt.Fprintf(response, "things for %s\n", caller.Subject)
	})
	mux := http.NewServeMux()
	mux.Handle("/things", resource.Middleware(things, isis.RequireScope("read")))
	log.Fatal(http.ListenAndServe(":8080", mux))
}
