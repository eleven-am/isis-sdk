package isis

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestApplicationOriginResponse(t *testing.T) {
	raw, err := os.ReadFile("../spec/vectors/v1/application_origin_lookup.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Responses []struct {
			Name       string
			Status     int
			Body       string
			Registered *bool
		}
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, entry := range vectors.Responses {
		t.Run(entry.Name, func(t *testing.T) {
			response := &http.Response{StatusCode: entry.Status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(entry.Body))}
			got, err := readApplicationOrigin(response)
			if entry.Registered == nil {
				if err == nil {
					t.Fatalf("readApplicationOrigin accepted HTTP %d: %s", entry.Status, entry.Body)
				}
			} else if err != nil || got != *entry.Registered {
				t.Fatalf("readApplicationOrigin = %t, %v, want %t", got, err, *entry.Registered)
			}
		})
	}
}
