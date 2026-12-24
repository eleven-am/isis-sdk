package isistest

import (
	"net/http"
	"strings"
)

func (server *Server) discovery(response http.ResponseWriter, _ *http.Request) {
	issuer := server.URL()
	base := strings.TrimSuffix(issuer, "/")
	document := map[string]any{
		"issuer":                                         issuer,
		"authorization_endpoint":                         base + "/oauth2/authorize",
		"token_endpoint":                                 base + "/oauth2/token",
		"introspection_endpoint":                         base + "/oauth2/introspect",
		"end_session_endpoint":                           base + "/oauth2/logout",
		"jwks_uri":                                       base + "/.well-known/jwks.json",
		"response_types_supported":                       []string{"code"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{string(server.algorithm)},
		"authorization_response_iss_parameter_supported": !server.omitIssuer(),
	}
	if server.omitTokenEndpoint {
		delete(document, "token_endpoint")
	}
	if server.omitEndSession {
		delete(document, "end_session_endpoint")
	}
	writeJSON(response, http.StatusOK, document)
}

func (server *Server) omitIssuer() bool {
	server.mu.Lock()
	defer server.mu.Unlock()
	return server.omitISS
}
