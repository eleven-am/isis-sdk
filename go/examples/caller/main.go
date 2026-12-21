package main

import (
	"context"
	"io"
	"log"
	"os"

	isis "github.com/eleven-am/isis-sdk/go"
)

func main() {
	ctx := context.Background()
	issuer, err := isis.Discover(ctx, os.Getenv("ISIS_ISSUER"))
	if err != nil {
		log.Fatal(err)
	}
	service, err := issuer.Service(isis.ServiceConfig{
		ClientID: os.Getenv("SERVICE_CLIENT_ID"),
		Auth:     isis.ClientSecret(os.Getenv("SERVICE_CLIENT_SECRET")),
	})
	if err != nil {
		log.Fatal(err)
	}
	resourceURI := os.Getenv("RESOURCE_URI")
	reply, err := service.Client(ctx, resourceURI, "read").Get(resourceURI + "/things")
	if err != nil {
		log.Fatal(err)
	}
	defer reply.Body.Close()
	body, _ := io.ReadAll(reply.Body)
	log.Printf("%d %s", reply.StatusCode, body)
}
