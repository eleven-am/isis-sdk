package isis

import (
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/eleven-am/isis-sdk/go/approvals"
)

func TestApprovalDecisionMethods(t *testing.T) {
	raw, err := os.ReadFile("../spec/vectors/v1/approval_decision_methods.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name           string
		Method         approvals.DecisionMethod
		ACR            string
		AMR            json.RawMessage
		RequirePasskey bool `json:"require_passkey"`
		Default        bool `json:"default"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors {
		t.Run(vector.Name, func(t *testing.T) {
			if got := acceptsDecisionMethod(ApprovalClientOptions{RequirePasskey: true}, vector.Method, vector.ACR, vector.AMR); got != vector.RequirePasskey {
				t.Errorf("require_passkey accepts = %v, want %v", got, vector.RequirePasskey)
			}
			if got := acceptsDecisionMethod(ApprovalClientOptions{}, vector.Method, vector.ACR, vector.AMR); got != vector.Default {
				t.Errorf("default accepts = %v, want %v", got, vector.Default)
			}
		})
	}
}

func TestApprovalDetailsAddsMinimumMethodOnlyWhenRequired(t *testing.T) {
	for _, options := range []ApprovalClientOptions{{}, {RequirePasskey: true}} {
		client := &ApprovalClient{options: options}
		raw, err := json.Marshal(client.actionDetails(approvals.Record{}))
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		method, present := fields["minimum_method"]
		if present != options.RequirePasskey || (present && method != "passkey") {
			t.Fatalf("options %+v sent minimum_method = %v, present %t", options, method, present)
		}
	}
}

func TestApprovalRequestErrors(t *testing.T) {
	raw, err := os.ReadFile("../spec/vectors/v1/approval_request_errors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name   string
		Path   string
		Code   string
		Status int            `json:"http_status"`
		Claims map[string]any `json:"gate_claims"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) != 4 {
		t.Fatalf("invalid request error vectors: %v", err)
	}
	client := &ApprovalClient{issuer: &Issuer{url: "https://issuer.example.test"}}
	for _, vector := range vectors {
		t.Run(vector.Name, func(t *testing.T) {
			want := approvals.ErrOwnerRequired
			if vector.Code == "approval_action_not_enabled" {
				want = approvals.ErrActionNotEnabled
			}
			switch vector.Path {
			case "gate":
				vector.Claims["iss"] = client.issuer.url
				claims, err := json.Marshal(vector.Claims)
				if err != nil {
					t.Fatal(err)
				}
				caller := Caller{isisGateVerified: true, claims: claims}
				if _, err := client.ApprovalGrant(t.Context(), caller); !errors.Is(err, want) {
					t.Fatalf("grant error = %v, want %v", err, want)
				}
				caller.isisGateVerified = false
				if _, err := client.ApprovalGrant(t.Context(), caller); !errors.Is(err, approvals.ErrUnavailable) {
					t.Fatalf("unverified grant error = %v, want unavailable", err)
				}
			case "backchannel":
				body, err := json.Marshal(map[string]string{"error": vector.Code})
				if err != nil {
					t.Fatal(err)
				}
				if err := approvalFailure(endpointResponse{status: vector.Status, body: body}); !errors.Is(err, want) {
					t.Fatalf("wire error = %v, want %v", err, want)
				}
			default:
				t.Fatalf("unknown request error path %q", vector.Path)
			}
		})
	}
}
