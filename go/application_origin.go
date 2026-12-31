package isis

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
)

const applicationOriginScope = "isis.application_origins:read"

// IsRegisteredApplicationOrigin checks an exact serialized origin with the issuer.
// The service needs the application origin read grant. The issuer alone decides whether
// the origin is registered. A refusal or an invalid response returns an error.
func (client *ServiceClient) IsRegisteredApplicationOrigin(ctx context.Context, origin string) (bool, error) {
	query := url.Values{"origin": {origin}}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		client.issuer.url+"/api/application-origin?"+query.Encode(), nil)
	if err != nil {
		return false, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.origins.Do(request)
	if err != nil {
		return false, err
	}
	defer response.Body.Close()
	return readApplicationOrigin(response)
}

func readApplicationOrigin(response *http.Response) (bool, error) {
	raw, err := readResourceJSON(response, "application origin")
	if err != nil {
		return false, err
	}
	return decodeApplicationOrigin(raw)
}

func decodeApplicationOrigin(raw []byte) (bool, error) {
	var body map[string]json.RawMessage
	var registered *bool
	if err := json.Unmarshal(raw, &body); err != nil || len(body) != 1 ||
		json.Unmarshal(body["registered"], &registered) != nil || registered == nil {
		return false, &OAuthError{Code: "invalid_response", Description: "the origin lookup response lacks a boolean registered value", Status: http.StatusOK}
	}
	return *registered, nil
}
