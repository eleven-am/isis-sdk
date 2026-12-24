package isistest

import (
	"encoding/json"
	"net/http"
)

func writeJSON(response http.ResponseWriter, status int, body any) {
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("Cache-Control", "no-store")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(body)
}

func writeError(response http.ResponseWriter, status int, code string, description string) {
	writeJSON(response, status, map[string]string{"error": code, "error_description": description})
}
