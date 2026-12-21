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
	gate, err := issuer.Gate(os.Getenv("APP_PUBLIC_ORIGIN"))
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
