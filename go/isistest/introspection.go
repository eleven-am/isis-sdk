package isistest

import (
	"net/http"
)

func (server *Server) introspectionEndpoint(response http.ResponseWriter, request *http.Request) {
	if err := request.ParseForm(); err != nil {
		writeError(response, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	record := TokenRequest{Form: request.PostForm, Header: request.Header.Clone()}
	client, failure := server.authenticate(request, &record)
	if failure == "" && client.Public {
		failure = "introspection needs a confidential client"
	}
	if failure != "" {
		writeError(response, http.StatusUnauthorized, "invalid_client", failure)
		return
	}
	server.mu.Lock()
	inspect := server.inspect
	server.requests = append(server.requests, record)
	server.mu.Unlock()
	writeJSON(response, http.StatusOK, inspect(request.PostForm.Get("token")))
}
